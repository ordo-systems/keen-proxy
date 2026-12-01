import type { NdmsPolicyStatus } from './types'

// The selected policy is opaque; a display name exists only while the daemon
// can still report the catalog.
export function ndmsPolicyName(status: NdmsPolicyStatus | undefined, id: string | undefined): string | undefined {
  if (!id) return
  return status?.policies.find(policy => policy.id === id)?.name
}

// Reasons the panel must surface for the current catalog and selection. An
// empty list means the selection controls are usable without a warning.
export function ndmsNotices(status: NdmsPolicyStatus | undefined, selected: string | undefined): string[] {
  if (!status) return ['checking']
  // An unsupported platform explains itself; a retained selection is inert.
  if (status.state === 'unsupported') return selected ? [status.reason ?? 'platform'] : []
  const notices: string[] = []
  if (status.state === 'stale') notices.push('stale')
  if (status.state === 'unavailable') notices.push(status.reason ?? 'read')
  if (status.state === 'ready' && status.policies.length === 0) notices.push('empty')
  // A catalog that was never read cannot prove the policy is missing.
  if ((status.state === 'ready' || status.state === 'stale') &&
    selected && !status.policies.some(policy => policy.id === selected)) notices.push('policy_missing')
  return notices
}

// Only a live or retained catalog can offer a choice. Unsupported, unavailable,
// and empty catalogs keep an existing selection inert until the user removes it.
export function ndmsSelectable(status: NdmsPolicyStatus | undefined): boolean {
  return (status?.state === 'ready' || status?.state === 'stale') && status.policies.length > 0
}

// Hidden on platforms without NDMS, unless a configured selection must remain
// visible and removable.
export function ndmsPanelVisible(status: NdmsPolicyStatus | undefined, selected: string | undefined): boolean {
  if (!status) return false
  return status.state !== 'unsupported' || !!selected
}