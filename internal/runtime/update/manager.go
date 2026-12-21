package update

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

const (
	defaultTime   = "04:00"
	checkInterval = 6 * time.Hour
	checkCooldown = 30 * time.Second
	busyRetry     = 10 * time.Second
)

var (
	ErrUnavailable          = errors.New("updates require a managed installation")
	ErrPreferences          = errors.New("expected a router-local time in HH:MM format")
	ErrTarget               = errors.New("the requested release is no longer available")
	ErrBusy                 = errors.New("update operation is busy; try again")
	ErrPackageManaged       = errors.New("this installation is package-managed; use the package installation procedure")
	ErrMigrationUnavailable = errors.New("package migration is unavailable for this installation or release")
)

// Preferences schedules optional daily installation in the router's local time.
// MigrateToPackage is an API-only field: nil preserves the saved choice, while
// raw status reads expose the effective choice from the raw-only marker and
// deterministic platform support. Managed status omits it.
type Preferences struct {
	Enabled          bool   `json:"enabled"`
	Time             string `json:"time"`
	MigrateToPackage *bool  `json:"migrate_to_package,omitempty"`
}

type schedule struct {
	Preferences
	AttemptDate string `json:"attempt_date,omitempty"`
}

type releaseIdentity struct{ tag, variant string }

type installState struct {
	Current, Variant string
	Previous         releaseIdentity
}

// Job is persisted across service restarts by the detached installer.
type Job struct {
	State  string `json:"state"`
	Target string `json:"target"`
}

// InstallerLog holds a bounded, sanitized tail of the updater worker's installer.log.
type InstallerLog struct {
	Available bool   `json:"available"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated,omitempty"`
}

const maxInstallerLogBytes = 64 * 1024

func sanitizeInstallerLog(raw []byte) string {
	s := strings.ToValidUTF8(string(raw), "\uFFFD")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// Status exposes release information and progress without leaking installer logs.
type Status struct {
	Available                   bool        `json:"available"`
	PackageManaged              bool        `json:"package_managed,omitempty"`
	PackageMigrationAvailable   bool        `json:"package_migration_available,omitempty"`
	PackageMigrationUnsupported bool        `json:"package_migration_unsupported,omitempty"`
	PackageTransactionPending   bool        `json:"package_transaction_pending,omitempty"`
	MigrationPreferenceError    bool        `json:"migration_preference_error,omitempty"`
	Current                     string      `json:"current,omitempty"`
	Previous                    string      `json:"previous,omitempty"`
	Latest                      string      `json:"latest,omitempty"`
	CheckedAt                   *time.Time  `json:"checked_at,omitempty"`
	CheckFailed                 bool        `json:"check_failed,omitempty"`
	Preferences                 Preferences `json:"prefs"`
	Job                         *Job        `json:"job,omitempty"`
	RouterTime                  string      `json:"router_time,omitempty"`
}

// Manager coordinates release checks and owns the updater's separate preferences.
type Manager struct {
	mu                  sync.Mutex
	metadata, dir, arch string
	platform            string
	prefix, shell       string
	client              *http.Client
	log                 *slog.Logger
	start               func(installState, releaseIdentity) error
	latest              releaseInfo
	variant             string
	rollbackReady       releaseIdentity
	checked             time.Time
	checkFailed         bool
	prefsWarned         atomic.Bool
	rawOnlyWarned       atomic.Bool
}

// NewAt creates an updater for explicit installation paths. NewManaged
// discovers supported router layouts; this supports isolated installations.
func NewAt(metadata, dir, prefix, shell, arch, platform string, log *slog.Logger) *Manager {
	return newManager(metadata, dir, prefix, shell, arch, platform, log)
}

func newManager(metadata, dir, prefix, shell, arch, platform string, log *slog.Logger) *Manager {
	if err := os.MkdirAll(dir, 0700); err != nil {
		if log != nil {
			log.Warn("could not prepare update state", "err", err)
		}
		return nil
	}
	m := &Manager{
		metadata: metadata, dir: dir, arch: arch, platform: platform, log: log,
		prefix: prefix, shell: shell,
		client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
	m.start = m.launch
	return m
}

func (m *Manager) installed() installState {
	if m == nil {
		return installState{}
	}
	f, err := os.Open(m.metadata)
	if err != nil {
		return installState{}
	}
	defer f.Close()
	return readInstall(f)
}

// packageState identifies package ownership and treats any ownership marker or
// transaction that is unreadable or unsafe as a write barrier. A recognized
// package owner is a supported installation owner, not a block by itself.
// It reports the transaction barrier separately from ownership and job state.
func (m *Manager) packageState() (managed, transactionPending bool, blocked error) {
	if m.metadata == "" {
		return false, false, nil
	}
	path := filepath.Join(filepath.Dir(m.metadata), "package-owner")
	info, err := os.Lstat(path)
	if !errors.Is(err, os.ErrNotExist) {
		blocked = ErrUnavailable
		if err == nil && info.Mode().IsRegular() && info.Size() <= 32 && readKnownPackageOwner(path) {
			managed, blocked = true, nil
		}
	}
	transactionPending = m.packageTransactionPending()
	if transactionPending {
		blocked = ErrBusy
	}
	return managed, transactionPending, blocked
}

// rawOnlyPath is the single on-disk source of the migration opt-out beside the
// release record. An absent marker enables migration preference for raw installs.
func (m *Manager) rawOnlyPath() string {
	if m == nil || m.metadata == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(m.metadata), "raw-only")
}

// rawOnlyError is safe to return through the management API. It identifies the
// invalid marker without exposing its local path or underlying filesystem
// error; those details stay in the bounded local warning log.
type rawOnlyError struct {
	path  string
	cause error
}

func (e *rawOnlyError) Error() string {
	return "updates are blocked by an invalid raw-only migration marker beside the release record; repair or remove it before retrying"
}

func (e *rawOnlyError) Unwrap() []error { return []error{ErrUnavailable, e.cause} }

// rawOnlyState validates the regular marker with the exact content "1\n".
// Unsafe or malformed markers fail closed instead of guessing a preference.
func (m *Manager) rawOnlyState() (bool, error) {
	if m == nil {
		return false, nil
	}
	path := m.rawOnlyPath()
	if path == "" {
		m.rawOnlyWarned.Store(false)
		return false, nil
	}
	fail := func(cause error) (bool, error) {
		if m.rawOnlyWarned.CompareAndSwap(false, true) && m.log != nil {
			m.log.Warn("invalid raw-only migration marker; updates are blocked", "path", path, "err", cause)
		}
		return false, &rawOnlyError{path: path, cause: cause}
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		m.rawOnlyWarned.Store(false)
		return false, nil
	}
	if err != nil {
		return fail(fmt.Errorf("inspect marker: %w", err))
	}
	if !info.Mode().IsRegular() {
		return fail(fmt.Errorf("marker is not a regular file (mode %s)", info.Mode()))
	}
	if info.Size() != 2 {
		return fail(fmt.Errorf("marker size is %d bytes, want 2", info.Size()))
	}
	f, err := os.Open(path)
	if err != nil {
		return fail(fmt.Errorf("open marker: %w", err))
	}
	opened, statErr := f.Stat()
	b, readErr := io.ReadAll(io.LimitReader(f, 3))
	closeErr := f.Close()
	switch {
	case statErr != nil:
		return fail(fmt.Errorf("stat opened marker: %w", statErr))
	case !opened.Mode().IsRegular():
		return fail(errors.New("opened marker is not a regular file"))
	case opened.Size() != 2:
		return fail(fmt.Errorf("opened marker size is %d bytes, want 2", opened.Size()))
	case !os.SameFile(info, opened):
		return fail(errors.New("marker changed while opening"))
	case readErr != nil:
		return fail(fmt.Errorf("read marker: %w", readErr))
	case closeErr != nil:
		return fail(fmt.Errorf("close marker: %w", closeErr))
	case len(b) != 2 || string(b) != "1\n":
		return fail(fmt.Errorf("marker content is %q; want %q", string(b), "1\n"))
	}
	m.rawOnlyWarned.Store(false)
	return true, nil
}

// setRawOnly updates the opt-out marker atomically and restores the previous
// state if synchronization fails after a visible change.
func (m *Manager) setRawOnly(optOut bool) error {
	path := m.rawOnlyPath()
	if path == "" {
		return ErrUnavailable
	}
	current, err := m.rawOnlyState()
	if err != nil {
		return err
	}
	if current == optOut {
		return nil
	}
	dir := filepath.Dir(path)
	if optOut {
		if err := writePrivate(dir, "raw-only", []byte("1\n")); err != nil {
			// A directory sync error happens after the rename, so undo it if needed.
			if present, checkErr := m.rawOnlyState(); checkErr == nil && present {
				if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
					return errors.Join(err, removeErr)
				}
			}
			return err
		}
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDirectory(dir); err != nil {
		// Preserve the opt-out rather than claiming a durable enabling removal.
		restoreErr := writePrivate(dir, "raw-only", []byte("1\n"))
		return errors.Join(err, restoreErr)
	}
	return nil
}

func syncDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(syncDir(d), d.Close())
}

func preferenceBool(value bool) *bool { return &value }

// readKnownPackageOwner reads a regular marker with an observed size of at
// most 32 bytes. The read limit also detects growth past that size.
func readKnownPackageOwner(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, 33))
	f.Close()
	name := strings.TrimSpace(string(b))
	return err == nil && len(b) <= 32 && (name == "keenproxy" || name == "keenproxy-lite")
}

// Either transaction marker can remain after an interrupted package operation.
func (m *Manager) packageTransactionPending() bool {
	if m.metadata == "" {
		return false
	}
	dir := filepath.Dir(m.metadata)
	for _, name := range []string{"migration-in-progress", "package-install-in-progress"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

func readInstall(r io.Reader) installState {
	fields := make(map[string]string)
	scan := bufio.NewScanner(io.LimitReader(r, 512))
	for scan.Scan() {
		if key, value, ok := strings.Cut(scan.Text(), " "); ok {
			fields[key] = value
		}
	}
	s := installState{Current: fields["current"], Variant: fields["variant"]}
	if !validInstallIdentity(s.Current, s.Variant) || scan.Err() != nil {
		return installState{}
	}
	previousVariant, ok := fields["previous_variant"]
	if !ok {
		previousVariant = s.Variant
	}
	previousTag := fields["previous"]
	if validInstallIdentity(previousTag, previousVariant) && previousTag != s.Current {
		s.Previous = releaseIdentity{tag: previousTag, variant: previousVariant}
	}
	return s
}

// Both installed and rollback identities must name a stable, supported release.
func validInstallIdentity(tag, variant string) bool {
	return stable.MatchString(tag) && (variant == "full" || variant == "lite")
}

func defaultSchedule() schedule {
	return schedule{Preferences: Preferences{Time: defaultTime}}
}

func (m *Manager) settings() (schedule, error) {
	defaults := defaultSchedule()
	path := filepath.Join(m.dir, "preferences.json")
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		m.prefsWarned.Store(false)
		return defaults, nil
	}
	if err != nil {
		return defaults, err
	}
	var persisted struct {
		Enabled     bool   `json:"enabled"`
		Time        string `json:"time"`
		AttemptDate string `json:"attempt_date,omitempty"`
	}
	if err = json.Unmarshal(b, &persisted); err == nil && !validTime(persisted.Time) {
		err = ErrPreferences
	}
	if err != nil {
		if m.prefsWarned.CompareAndSwap(false, true) && m.log != nil {
			m.log.Warn("invalid update preferences; falling back to defaults with scheduled installation disabled", "path", path, "err", err)
		}
		return defaults, nil
	}
	// Migration preference is derived from the raw-only marker, never from JSON.
	m.prefsWarned.Store(false)
	return schedule{
		Preferences: Preferences{Enabled: persisted.Enabled, Time: persisted.Time},
		AttemptDate: persisted.AttemptDate,
	}, nil
}

func validTime(value string) bool {
	t, err := time.Parse("15:04", value)
	return err == nil && t.Format("15:04") == value
}

func (m *Manager) save(s schedule) error {
	persisted := schedule{
		Preferences: Preferences{Enabled: s.Preferences.Enabled, Time: s.Preferences.Time},
		AttemptDate: s.AttemptDate,
	}
	b, err := json.Marshal(persisted)
	if err != nil {
		return err
	}
	if err := writePrivate(m.dir, "preferences.json", b); err != nil {
		return err
	}
	m.prefsWarned.Store(false)
	return nil
}

// Status reads persistent job state so a reconnected UI sees the same operation.
func (m *Manager) Status() Status {
	s := Status{Preferences: Preferences{Time: defaultTime}}
	if m == nil {
		return s
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	managed, transactionPending, blocked := m.packageState()
	rawOnly, markerErr := m.rawOnlyState()
	if markerErr != nil {
		s.MigrationPreferenceError = true
		if blocked == nil {
			blocked = markerErr
		}
	}
	current := m.installed()
	s.PackageManaged, s.PackageTransactionPending, s.Current = managed, transactionPending, current.Current
	s.PackageMigrationUnsupported = !managed && m.packageMigrationUnsupported()
	if blocked != nil {
		s.Job = m.job()
		return s
	}
	if current.Current == "" {
		return s
	}
	s.Available = true
	var migration *bool
	if !managed {
		migration = preferenceBool(!rawOnly && !s.PackageMigrationUnsupported)
	}
	if prefs, err := m.settings(); err == nil {
		prefs.Preferences.MigrateToPackage = migration
		s.Preferences = prefs.Preferences
	} else {
		s.Preferences.MigrateToPackage = migration
	}
	if !managed {
		s.Previous = m.rollbackCandidate(current).tag
	}
	s.RouterTime = time.Now().Format(time.RFC3339)
	if !m.checked.IsZero() && m.variant == current.Variant {
		checked := m.checked
		s.CheckedAt, s.CheckFailed = &checked, m.checkFailed
		s.Latest = m.candidate(current, managed)
	}
	s.Job = m.job()
	s.PackageMigrationAvailable = !managed && s.Latest != "" &&
		(s.Job == nil || s.Job.State != "running") && m.canMigrate()
	return s
}

// Check refreshes the cache at most once per interval, including failed checks.
func (m *Manager) Check(ctx context.Context, manual bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	managed, _, blocked := m.packageState()
	if blocked != nil {
		return
	}
	if _, err := m.rawOnlyState(); err != nil {
		return
	}
	current := m.installed()
	if current.Current == "" {
		return
	}
	interval := checkInterval
	if manual {
		interval = checkCooldown
	}
	if m.variant == current.Variant && time.Since(m.checked) < interval {
		return
	}
	latest, err := fetchLatest(ctx, m.client, current.Variant, m.arch, m.platform)
	m.latest, m.variant, m.checked, m.checkFailed = latest, current.Variant, time.Now(), err != nil
	if err != nil && m.log != nil {
		m.log.Debug("release check failed", "err", releaseDiagnostic(err))
	}
	if managed {
		m.rollbackReady = releaseIdentity{}
		return
	}
	m.confirmRollback(ctx, current)
}

// Client errors can embed a signed Location header even when redirects are disabled.
func releaseDiagnostic(err error) string {
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		return "release request failed"
	}
	return err.Error()
}

func (m *Manager) confirmRollback(ctx context.Context, current installState) {
	m.rollbackReady = releaseIdentity{}
	previous := current.Previous
	if m.platform != "openwrt" || previous.tag == "" {
		return
	}
	release, err := fetchTagged(ctx, m.client, previous.tag, previous.variant, m.arch, m.platform)
	if err != nil {
		if m.log != nil {
			m.log.Debug("previous release is not a native rollback target", "err", releaseDiagnostic(err))
		}
		return
	}
	if release.tag == previous.tag {
		m.rollbackReady = previous
	}
}

type preferencesSnapshot struct {
	exists bool
	data   []byte
}

func readPreferencesSnapshot(dir string) (preferencesSnapshot, error) {
	data, err := os.ReadFile(filepath.Join(dir, "preferences.json"))
	if errors.Is(err, os.ErrNotExist) {
		return preferencesSnapshot{}, nil
	}
	if err != nil {
		return preferencesSnapshot{}, err
	}
	return preferencesSnapshot{exists: true, data: data}, nil
}

// restorePreferencesSnapshot compensates the visible file after a failed
// atomic publish (rename followed by directory sync error). It is a no-op if
// the file still matches the prior snapshot.
func restorePreferencesSnapshot(dir string, snapshot preferencesSnapshot) error {
	path := filepath.Join(dir, "preferences.json")
	current, err := os.ReadFile(path)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if exists == snapshot.exists && (!exists || bytes.Equal(current, snapshot.data)) {
		return nil
	}
	if snapshot.exists {
		return writePrivate(dir, "preferences.json", snapshot.data)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDirectory(dir)
}

// SetPreferences writes scheduler settings independently of the routing draft.
// A nil migration field preserves the saved marker through schedule-only saves.
// The shared job lock keeps the marker write atomic with worker launch while
// active workers hold the exclusive lock.
func (m *Manager) SetPreferences(p Preferences) error {
	if m == nil {
		return ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.WithoutInstall(func() error {
		return m.setPreferencesLocked(p)
	})
}

func (m *Manager) setPreferencesLocked(p Preferences) error {
	managed, _, blocked := m.packageState()
	if blocked != nil {
		return blocked
	}
	if m.installed().Current == "" {
		if managed {
			return ErrPackageManaged
		}
		return ErrUnavailable
	}
	if !validTime(p.Time) {
		return ErrPreferences
	}
	rawOnly, err := m.rawOnlyState()
	if err != nil {
		return err
	}
	if managed && p.MigrateToPackage != nil {
		return ErrPackageManaged
	}
	s, err := m.settings()
	if err != nil {
		return err
	}
	before, err := readPreferencesSnapshot(m.dir)
	if err != nil {
		return err
	}
	s.Preferences = Preferences{Enabled: p.Enabled, Time: p.Time}
	var mutationErr error
	if err := m.save(s); err != nil {
		mutationErr = err
	} else if p.MigrateToPackage != nil {
		desiredOptOut := !*p.MigrateToPackage
		if desiredOptOut != rawOnly {
			mutationErr = m.setRawOnly(desiredOptOut)
		}
	}
	if mutationErr == nil {
		return nil
	}
	var rollbackErrs []error
	if err := restorePreferencesSnapshot(m.dir, before); err != nil {
		rollbackErrs = append(rollbackErrs, err)
	}
	if err := m.setRawOnly(rawOnly); err != nil {
		rollbackErrs = append(rollbackErrs, err)
	}
	if len(rollbackErrs) == 0 {
		return mutationErr
	}
	return errors.Join(append([]error{mutationErr}, rollbackErrs...)...)
}

// Start accepts the checked latest version using saved migration preference,
// or an eligible rollback version. Rollback never migrates.
func (m *Manager) Start(target string, rollback bool) error {
	return m.installChecked(target, rollback, nil)
}

// Install accepts an explicit per-action migration choice; nil follows the
// saved preference. Rollback never migrates, and managed installs upgrade
// through the package installer without migrating.
func (m *Manager) Install(target string, rollback bool, migrate *bool) error {
	return m.installChecked(target, rollback, migrate)
}

// MigrateToPackage explicitly hands a checked same-variant update to the package installer.
func (m *Manager) MigrateToPackage(target string) error {
	explicit := true
	return m.installChecked(target, false, &explicit)
}

func (m *Manager) installChecked(target string, rollback bool, migrate *bool) error {
	if m == nil {
		return ErrUnavailable
	}
	if rollback && migrate != nil && *migrate {
		return ErrMigrationUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	managed, _, blocked := m.packageState()
	if blocked != nil {
		return blocked
	}
	rawOnly, err := m.rawOnlyState()
	if err != nil {
		return err
	}
	current := m.installed()
	if current.Current == "" {
		if managed {
			return ErrPackageManaged
		}
		return ErrUnavailable
	}
	if rollback {
		if managed {
			return ErrTarget
		}
		expected := m.rollbackCandidate(current)
		if expected.tag == "" || expected.tag != target {
			return ErrTarget
		}
		return m.startRollback(current, expected)
	}
	if managed {
		if migrate != nil && *migrate {
			return ErrMigrationUnavailable
		}
		expected := releaseIdentity{tag: m.candidate(current, true), variant: current.Variant}
		if expected.tag == "" || expected.tag != target {
			return ErrTarget
		}
		return m.launchUpgrade(current, expected)
	}
	expected := releaseIdentity{tag: m.candidate(current, false), variant: current.Variant}
	if expected.tag == "" || expected.tag != target {
		return ErrTarget
	}
	preferMigration := !rawOnly && !m.packageMigrationUnsupported()
	explicitChoice := false
	if migrate != nil {
		preferMigration = *migrate
		explicitChoice = true
	}
	if preferMigration {
		if !m.canMigrate() {
			return ErrMigrationUnavailable
		}
		if explicitChoice {
			return m.launchMigrationOverride(current, expected)
		}
		return m.launchMigration(current, expected)
	}
	return m.start(current, expected)
}

// A release's public assets signal potential feed availability. The installer
// must still verify the signed feed and find the exact package before handoff.
func (m *Manager) canMigrate() bool {
	return !m.packageMigrationUnsupported() && m.latest.offersPackage(m.packageSigningAsset())
}

// Package installations only offer checked releases with compatible signed
// package assets, never a raw bootstrap fallback.
func (m *Manager) canUpgrade() bool {
	return m.canMigrate()
}

func (m *Manager) candidate(current installState, managed bool) string {
	if m.variant != current.Variant || !newer(m.latest.tag, current.Current) {
		return ""
	}
	if managed && !m.canUpgrade() {
		return ""
	}
	return m.latest.tag
}

func (m *Manager) rollbackCandidate(current installState) releaseIdentity {
	if m.platform == "openwrt" && (m.rollbackReady != current.Previous || m.variant != current.Variant) {
		return releaseIdentity{}
	}
	return current.Previous
}

func (m *Manager) startRollback(current installState, target releaseIdentity) error {
	s, err := m.settings()
	if err != nil {
		return err
	}
	before := s
	s.Enabled = false
	if err := m.save(s); err != nil {
		return err
	}
	if err := m.start(current, target); err != nil {
		return errors.Join(err, m.save(before))
	}
	return nil
}

func due(p Preferences, attempted string, now time.Time) bool {
	return p.Enabled && attempted != now.Format(time.DateOnly) && p.Time == now.Format("15:04")
}

// scheduled reports whether lock contention warrants another try in this minute.
func (m *Manager) scheduled(ctx context.Context, now func() time.Time) bool {
	if _, _, blocked := m.packageState(); blocked != nil {
		return false
	}
	if _, err := m.rawOnlyState(); err != nil {
		return false
	}
	s, err := m.settings()
	if err != nil || !due(s.Preferences, s.AttemptDate, now()) {
		return false
	}
	m.Check(ctx, true)
	if ctx.Err() != nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	managed, _, blocked := m.packageState()
	if blocked != nil {
		return false
	}
	rawOnly, err := m.rawOnlyState()
	if err != nil {
		return false
	}
	s, err = m.settings()
	current := m.installed()
	target := m.candidate(current, managed)
	currentTime := now()
	if err != nil || !due(s.Preferences, s.AttemptDate, currentTime) || target == "" {
		return false
	}
	before := s
	s.AttemptDate = currentTime.Format(time.DateOnly)
	if err = m.save(s); err == nil {
		err = m.startScheduled(current, target, managed, rawOnly)
		if errors.Is(err, ErrBusy) {
			restoreErr := m.save(before)
			if restoreErr == nil {
				return true
			}
			err = errors.Join(err, restoreErr)
		}
	}
	if err != nil && m.log != nil {
		m.log.Warn("scheduled update failed to start", "err", err)
	}
	return false
}

// startScheduled launches the selected ownership path. Raw installs migrate
// only when the saved preference enables it on a package-capable platform,
// without falling back to raw when eligible assets are missing.
func (m *Manager) startScheduled(current installState, target string, managed, rawOnly bool) error {
	if managed {
		expected := releaseIdentity{tag: m.candidate(current, true), variant: current.Variant}
		if expected.tag == "" || expected.tag != target {
			return ErrTarget
		}
		return m.launchUpgrade(current, expected)
	}
	expected := releaseIdentity{tag: m.candidate(current, false), variant: current.Variant}
	if expected.tag == "" || expected.tag != target {
		return ErrTarget
	}
	if !rawOnly && !m.packageMigrationUnsupported() {
		if !m.canMigrate() {
			return ErrMigrationUnavailable
		}
		return m.launchMigration(current, expected)
	}
	return m.start(current, expected)
}

// Run checks for releases at startup and ticks on the router clock.
func (m *Manager) Run(ctx context.Context) {
	if m == nil {
		return
	}
	for {
		now := time.Now()
		// Measure the next tick before a network check can cross a minute boundary.
		next := now.Truncate(time.Minute).Add(time.Minute)
		if m.scheduled(ctx, time.Now) {
			if retry := now.Add(busyRetry); retry.Before(next) {
				next = retry
			}
		}
		m.Check(ctx, false)
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

var (
	syncFile = (*os.File).Sync
	syncDir  = (*os.File).Sync
)

// writePrivate atomically publishes a state file within the private updater directory.
func writePrivate(dir, name string, b []byte) error {
	f, err := os.CreateTemp(dir, ".state-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmp)
		}
	}()
	_, err = f.Write(b)
	if err == nil {
		err = syncFile(f)
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	renamed = true
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(syncDir(d), d.Close())
}
