package update

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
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
type Preferences struct {
	Enabled bool   `json:"enabled"`
	Time    string `json:"time"`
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

// Status exposes release information and progress without leaking installer logs.
type Status struct {
	Available                 bool        `json:"available"`
	PackageManaged            bool        `json:"package_managed,omitempty"`
	PackageMigrationAvailable bool        `json:"package_migration_available,omitempty"`
	PackageTransactionPending bool        `json:"package_transaction_pending,omitempty"`
	Current                   string      `json:"current,omitempty"`
	Previous                  string      `json:"previous,omitempty"`
	Latest                    string      `json:"latest,omitempty"`
	CheckedAt                 *time.Time  `json:"checked_at,omitempty"`
	CheckFailed               bool        `json:"check_failed,omitempty"`
	Preferences               Preferences `json:"prefs"`
	Job                       *Job        `json:"job,omitempty"`
	RouterTime                string      `json:"router_time,omitempty"`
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

// packageState treats any ownership marker as a write barrier, even if it is
// unreadable or cannot be identified as one of our two package names.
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
			managed, blocked = true, ErrPackageManaged
		}
	}
	transactionPending = m.packageTransactionPending()
	if transactionPending {
		blocked = ErrBusy
	}
	return managed, transactionPending, blocked
}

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
	var s schedule
	if err = json.Unmarshal(b, &s); err == nil && !validTime(s.Time) {
		err = ErrPreferences
	}
	if err != nil {
		if m.prefsWarned.CompareAndSwap(false, true) && m.log != nil {
			m.log.Warn("invalid update preferences; falling back to defaults with scheduled installation disabled", "path", path, "err", err)
		}
		return defaults, nil
	}
	m.prefsWarned.Store(false)
	return s, nil
}

func validTime(value string) bool {
	t, err := time.Parse("15:04", value)
	return err == nil && t.Format("15:04") == value
}

func (m *Manager) save(s schedule) error {
	b, err := json.Marshal(s)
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
	current := m.installed()
	s.PackageManaged, s.PackageTransactionPending, s.Current = managed, transactionPending, current.Current
	if blocked != nil {
		s.Job = m.job()
		return s
	}
	if current.Current == "" {
		return s
	}
	s.Available = true
	s.Previous = m.rollbackCandidate(current).tag
	if prefs, err := m.settings(); err == nil {
		s.Preferences = prefs.Preferences
	}
	s.RouterTime = time.Now().Format(time.RFC3339)
	if !m.checked.IsZero() && m.variant == current.Variant {
		checked := m.checked
		s.CheckedAt, s.CheckFailed = &checked, m.checkFailed
		s.Latest = m.candidate(current)
	}
	s.Job = m.job()
	s.PackageMigrationAvailable = s.Latest != "" && (s.Job == nil || s.Job.State != "running") && m.canMigrate()
	return s
}

// Check refreshes the cache at most once per interval, including failed checks.
func (m *Manager) Check(ctx context.Context, manual bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, _, blocked := m.packageState(); blocked != nil {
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
	if err != nil {
		m.log.Debug("release check failed", "err", releaseDiagnostic(err))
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
		m.log.Debug("previous release is not a native rollback target", "err", releaseDiagnostic(err))
		return
	}
	if release.tag == previous.tag {
		m.rollbackReady = previous
	}
}

// SetPreferences writes scheduler settings independently of the routing draft.
func (m *Manager) SetPreferences(p Preferences) error {
	if m == nil {
		return ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, _, blocked := m.packageState(); blocked != nil {
		return blocked
	}
	if m.installed().Current == "" {
		return ErrUnavailable
	}
	if !validTime(p.Time) {
		return ErrPreferences
	}
	s, err := m.settings()
	if err != nil {
		return err
	}
	s.Preferences = p
	return m.save(s)
}

// Start accepts only the checked latest version or an eligible rollback version.
func (m *Manager) Start(target string, rollback bool) error {
	return m.startChecked(target, rollback, false)
}

// MigrateToPackage explicitly hands a checked same-variant update to the package installer.
func (m *Manager) MigrateToPackage(target string) error {
	return m.startChecked(target, false, true)
}

func (m *Manager) startChecked(target string, rollback, migrate bool) error {
	if m == nil {
		return ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, _, blocked := m.packageState(); blocked != nil {
		return blocked
	}
	current := m.installed()
	if current.Current == "" {
		return ErrUnavailable
	}
	var expected releaseIdentity
	if rollback {
		expected = m.rollbackCandidate(current)
	} else {
		expected = releaseIdentity{tag: m.candidate(current), variant: current.Variant}
	}
	if expected.tag == "" || expected.tag != target {
		return ErrTarget
	}
	if rollback {
		return m.startRollback(current, expected)
	}
	if migrate {
		if !m.canMigrate() {
			return ErrMigrationUnavailable
		}
		return m.launchPackage(current, expected)
	}
	return m.start(current, expected)
}

// A release's public assets signal potential feed availability. The installer
// must still verify the signed feed and find the exact package before handoff.
func (m *Manager) canMigrate() bool {
	return m.latest.offersPackage(m.packageSigningAsset())
}

func (m *Manager) candidate(current installState) string {
	if m.variant == current.Variant && newer(m.latest.tag, current.Current) {
		return m.latest.tag
	}
	return ""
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
	if _, _, blocked := m.packageState(); blocked != nil {
		return false
	}
	s, err = m.settings()
	current := m.installed()
	target := m.candidate(current)
	currentTime := now()
	if err != nil || !due(s.Preferences, s.AttemptDate, currentTime) || target == "" {
		return false
	}
	before := s
	s.AttemptDate = currentTime.Format(time.DateOnly)
	if err = m.save(s); err == nil {
		err = m.start(current, releaseIdentity{tag: target, variant: current.Variant})
		if errors.Is(err, ErrBusy) {
			restoreErr := m.save(before)
			if restoreErr == nil {
				return true
			}
			err = errors.Join(err, restoreErr)
		}
	}
	if err != nil {
		m.log.Warn("scheduled update failed to start", "err", err)
	}
	return false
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
