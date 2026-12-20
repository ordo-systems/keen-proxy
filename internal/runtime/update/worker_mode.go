//go:build linux

package update

// workerMode selects the installer entry point and its post-lock ownership and
// preference checks. Migration chosen from saved preference revalidates the
// opt-out under the lock; explicit migration overrides that preference for one
// action only.
type workerMode uint8

const (
	workerRaw workerMode = iota
	workerMigratePreferred
	workerMigrateExplicit
	workerUpgrade
)
