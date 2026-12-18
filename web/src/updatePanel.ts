import type { UpdateStatus } from './types'

// Resolve pending transactions before diagnosing why new updates are blocked.
export function updatePanelMode(status: UpdateStatus) {
  if (status.package_transaction_pending) return status.job?.state === 'running' ? 'transaction-running' : 'recovery'
  if (status.migration_preference_error) return 'migration-preference-error'
  if (!status.available) return 'unavailable'
  return status.package_managed ? 'package-managed' : 'installer'
}

// Routine update controls are shared by both supported installation types.
export function updatesAvailable(status: UpdateStatus) {
  const mode = updatePanelMode(status)
  return mode === 'installer' || mode === 'package-managed'
}

// An authorization prompt cannot continue an update action while the updater is blocked or busy.
export function updateActionAvailable(status: UpdateStatus) {
  return updatesAvailable(status) && status.job?.state !== 'running'
}
