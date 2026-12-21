//go:build !linux

package update

import "log/slog"

// NewManaged reports no managed updater outside Linux.
func NewManaged(string, *slog.Logger) *Manager { return nil }

func (*Manager) job() *Job                         { return nil }
func (*Manager) packageSigningAsset() string       { return "" }
func (*Manager) packageMigrationUnsupported() bool { return false }
func (*Manager) launch(installState, releaseIdentity) error {
	return ErrUnavailable
}
func (*Manager) launchMigration(installState, releaseIdentity) error {
	return ErrMigrationUnavailable
}
func (*Manager) launchMigrationOverride(installState, releaseIdentity) error {
	return ErrMigrationUnavailable
}
func (*Manager) launchUpgrade(installState, releaseIdentity) error {
	return ErrUnavailable
}

// WithoutInstall runs the action directly where managed updates are unavailable.
func (*Manager) WithoutInstall(action func() error) error { return action() }

// InstallerLog reports no installer log outside Linux.
func (*Manager) InstallerLog() (InstallerLog, error) { return InstallerLog{}, nil }
