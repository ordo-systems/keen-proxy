package demo

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
)

const demoInstallDelay = 3 * time.Second

type demoUpdateError struct {
	status  int
	message string
}

func (e *demoUpdateError) Error() string   { return e.message }
func (e *demoUpdateError) HTTPStatus() int { return e.status }

// demoUpdates simulates the updater in memory for -ui-demo, matching the
// static browser demo: initial raw installation, rollback target, and the
// migration preference state machine without disk or network effects.
type demoUpdates struct {
	mu           sync.Mutex
	planned      string
	current      string
	previous     string
	managed      bool
	migrating    bool
	logMigrating bool
	prefs        update.Preferences
	job          *update.Job
	completeAt   time.Time
	checkedAt    time.Time
	now          func() time.Time
}

// SetUpdateClock overrides the time source used by simulated update schedules and jobs.
func (d *Demo) SetUpdateClock(now func() time.Time) {
	if now == nil {
		now = time.Now
	}
	d.mu.Lock()
	d.updateNow = now
	u := d.updates
	d.mu.Unlock()
	if u != nil {
		u.mu.Lock()
		u.now = now
		u.mu.Unlock()
	}
}

func (d *Demo) demoUpdates(releaseVersion string) *demoUpdates {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.updates == nil {
		d.updates = newDemoUpdates(releaseVersion, d.updateNow)
	}
	return d.updates
}

// DemoBuildIdentity returns the synthetic build identity for /api/status in demo mode.
func (d *Demo) DemoBuildIdentity(releaseVersion string) (version, variant, arch, revision string, dirty bool) {
	version = d.demoUpdates(releaseVersion).currentVersion()
	return version, "lite", "arm64", demoRevision(version), false
}

// DemoUpdateStatus returns the current simulated updater state.
func (d *Demo) DemoUpdateStatus(releaseVersion string) update.Status {
	return d.demoUpdates(releaseVersion).status()
}

// DemoUpdateCheck records a simulated release check and returns updated state.
func (d *Demo) DemoUpdateCheck(releaseVersion string) update.Status {
	return d.demoUpdates(releaseVersion).check()
}

// DemoUpdateSave validates and stores simulated update preferences.
func (d *Demo) DemoUpdateSave(releaseVersion string, prefs update.Preferences) error {
	return d.demoUpdates(releaseVersion).save(prefs)
}

// DemoUpdateInstall starts a simulated update, rollback, or package migration job.
func (d *Demo) DemoUpdateInstall(releaseVersion, target string, rollback bool, migrate *bool) error {
	return d.demoUpdates(releaseVersion).install(target, rollback, migrate)
}

// DemoUpdateLog returns a synthetic installer log after a simulated update or rollback has started.
func (d *Demo) DemoUpdateLog(releaseVersion string) update.InstallerLog {
	return d.demoUpdates(releaseVersion).installerLog()
}

func newDemoUpdates(releaseVersion string, now func() time.Time) *demoUpdates {
	if now == nil {
		now = time.Now
	}
	planned := demoUpdateVersion(releaseVersion)
	return &demoUpdates{
		planned:  planned,
		current:  planned,
		previous: previousDemoVersion(planned),
		prefs:    update.Preferences{Enabled: false, Time: "04:00", MigrateToPackage: demoBool(true)},
		now:      now,
	}
}

func demoBool(value bool) *bool { return &value }

func demoRevision(version string) string {
	var digits strings.Builder
	digits.WriteString("sim")
	for _, r := range version {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
		}
	}
	return digits.String()
}

func (u *demoUpdates) currentVersion() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.advanceLocked(u.now())
	return u.current
}

func demoUpdateVersion(version string) string {
	if version == "" {
		version = "v1.1.1"
	}
	if !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	return version
}

// previousDemoVersion matches the static demo's previous release label.
func previousDemoVersion(version string) string {
	parts := strings.Split(strings.TrimPrefix(version, "v"), ".")
	if len(parts) != 3 {
		return version
	}
	numbers := make([]int, 3)
	for i, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 {
			return version
		}
		numbers[i] = value
	}
	switch {
	case numbers[2] > 0:
		numbers[2]--
	case numbers[1] > 0:
		numbers[1]--
	case numbers[0] > 0:
		numbers[0]--
	}
	return fmt.Sprintf("v%d.%d.%d", numbers[0], numbers[1], numbers[2])
}

func copyDemoPreferences(p update.Preferences) update.Preferences {
	out := update.Preferences{Enabled: p.Enabled, Time: p.Time}
	if p.MigrateToPackage != nil {
		value := *p.MigrateToPackage
		out.MigrateToPackage = &value
	}
	return out
}

func demoMigrationPreferred(p update.Preferences) bool {
	return p.MigrateToPackage == nil || *p.MigrateToPackage
}

func validDemoTime(value string) bool {
	parsed, err := time.Parse("15:04", value)
	return err == nil && parsed.Format("15:04") == value
}

func (u *demoUpdates) beginLocked(target string, now time.Time, migrate bool) {
	u.job = &update.Job{State: "running", Target: target}
	u.migrating = migrate
	u.logMigrating = migrate
	u.completeAt = now.Add(demoInstallDelay)
}

func (u *demoUpdates) advanceLocked(now time.Time) {
	if u.job != nil && u.job.State == "running" {
		if !now.Before(u.completeAt) {
			u.previous, u.current = u.current, u.job.Target
			if u.migrating {
				u.managed = true
			}
			u.migrating = false
			u.job = &update.Job{State: "success", Target: u.current}
			u.completeAt = time.Time{}
		}
		return
	}
	// The static browser demo evaluates the saved schedule against UTC time.
	if u.prefs.Enabled && u.current != u.planned && u.prefs.Time == now.UTC().Format("15:04") {
		u.checkedAt = now
		u.beginLocked(u.planned, now, !u.managed && demoMigrationPreferred(u.prefs))
	}
}

func (u *demoUpdates) statusLocked(now time.Time) update.Status {
	u.advanceLocked(now)
	latest := ""
	if !u.checkedAt.IsZero() && u.current != u.planned {
		latest = u.planned
	}
	prefs := copyDemoPreferences(u.prefs)
	if u.managed {
		prefs.MigrateToPackage = nil
	}
	status := update.Status{
		Available:                 !u.migrating,
		PackageManaged:            u.managed,
		PackageTransactionPending: u.migrating,
		PackageMigrationAvailable: !u.managed && latest != "" && (u.job == nil || u.job.State != "running"),
		Current:                   u.current,
		Preferences:               prefs,
		RouterTime:                now.Format(time.RFC3339),
	}
	if !u.checkedAt.IsZero() {
		checked := u.checkedAt
		status.CheckedAt = &checked
	}
	if !u.managed && !u.migrating {
		status.Previous = u.previous
	}
	status.Latest = latest
	if u.job != nil {
		job := *u.job
		status.Job = &job
	}
	return status
}

func (u *demoUpdates) status() update.Status {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.statusLocked(u.now())
}

func (u *demoUpdates) check() update.Status {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.now()
	u.checkedAt = now
	return u.statusLocked(now)
}

func (u *demoUpdates) save(next update.Preferences) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.now()
	status := u.statusLocked(now)
	if (status.Job != nil && status.Job.State == "running") || (u.managed && next.MigrateToPackage != nil) {
		return &demoUpdateError{status: 409, message: "The simulated update state changed"}
	}
	if !validDemoTime(next.Time) {
		return &demoUpdateError{status: 400, message: "Expected time in HH:MM format"}
	}
	u.prefs.Enabled = next.Enabled
	u.prefs.Time = next.Time
	if next.MigrateToPackage != nil {
		value := *next.MigrateToPackage
		u.prefs.MigrateToPackage = &value
	}
	return nil
}

func (u *demoUpdates) install(target string, rollback bool, migrate *bool) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.now()
	status := u.statusLocked(now)
	selected := status.Latest
	if rollback {
		selected = status.Previous
	}
	if selected == "" || selected != target || (status.Job != nil && status.Job.State == "running") ||
		(!rollback && (status.CheckedAt == nil || status.CheckFailed)) ||
		(rollback && migrate != nil) || (u.managed && migrate != nil) {
		return &demoUpdateError{status: 409, message: "The simulated update state changed"}
	}
	migrating := false
	if !u.managed && !rollback {
		if migrate != nil {
			migrating = *migrate
		} else {
			migrating = demoMigrationPreferred(u.prefs)
		}
	}
	if migrating && !status.PackageMigrationAvailable {
		return &demoUpdateError{status: 409, message: "No compatible simulated package for this release"}
	}
	if rollback {
		u.prefs.Enabled = false
	}
	u.beginLocked(target, now, migrating)
	return nil
}

func (u *demoUpdates) installerLog() update.InstallerLog {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.advanceLocked(u.now())
	if u.job == nil {
		return update.InstallerLog{}
	}
	lines := []string{
		fmt.Sprintf("keenproxy-installer: target %s (demo)", u.job.Target),
		"keenproxy-installer: verifying release checksums",
	}
	if u.logMigrating {
		lines = append(lines, "keenproxy-installer: installing package via opkg")
	} else {
		lines = append(lines, "keenproxy-installer: extracting binary")
	}
	if u.job.State == "running" {
		lines = append(lines, "keenproxy-installer: applying update...")
	} else {
		lines = append(lines, "keenproxy-installer: restarting keenproxy service", "keenproxy-installer: update complete")
	}
	return update.InstallerLog{
		Available: true,
		Content:   strings.Join(lines, "\n") + "\n",
	}
}
