import type { UpdateStatus } from './types'

// A pending transaction takes precedence over installer availability and ownership.
export function updatePanelMode(status: UpdateStatus) {
  if (status.package_transaction_pending) return status.job?.state === 'running' ? 'transaction-running' : 'recovery'
  if (status.package_managed) return 'package-managed'
  return status.available ? 'installer' : 'unavailable'
}
