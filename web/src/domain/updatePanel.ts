import type { UpdateStatus } from '../types'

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

export type UpdateJobMessage = { key: string; params: Record<string, string> }

// Running and failed alerts name the requested version. A successful job does
// not assert it because a package feed may have installed a newer release; the
// current installed version stays in the existing version fields.
export function updateJobMessage(status: UpdateStatus): UpdateJobMessage | undefined {
  const job = status.job
  if (!job) return
  if (status.demo && job.state === 'running') {
    return { key: 'updates.demoRunning', params: { version: job.target } }
  }
  if (job.state === 'success') return { key: 'updates.job.success', params: {} }
  return { key: `updates.job.${job.state}`, params: { version: job.target } }
}
