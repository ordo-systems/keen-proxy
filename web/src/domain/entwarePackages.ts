import type { EntwarePackageDiagnostics, EntwarePackageStatus } from '../types'

// Keep the panel hidden until at least one probe confirms an applicable Entware
// installation so initial GET failures on OpenWrt/386/unmanaged hosts never
// flash an Entware card.
export function nextConfirmedApplicable(prev: boolean, status?: EntwarePackageDiagnostics): boolean {
  return prev || Boolean(status?.applicable)
}

export function shouldShowEntwarePackagesPanel(confirmedApplicable: boolean): boolean {
  return confirmedApplicable
}

export function missingEntwarePackages(status?: EntwarePackageDiagnostics): EntwarePackageStatus[] {
  return (status?.packages ?? []).filter((pkg) => !pkg.installed)
}

export function canSubmitEntwareInstall(opts: {
  open: boolean
  status?: EntwarePackageDiagnostics
  refreshing: boolean
  loading: boolean
  token: string
}): boolean {
  const { open, status, refreshing, loading, token } = opts
  if (!open || !status?.can_install || status.config_unreadable || status.config_issues.length > 0) {
    return false
  }
  if (missingEntwarePackages(status).length === 0 || refreshing || loading) {
    return false
  }
  if (status.token_required && !token.trim()) {
    return false
  }
  return true
}

export function entwareInstallOutcome(status: EntwarePackageDiagnostics): 'ready' | 'unverified' {
  return status.ready ? 'ready' : 'unverified'
}
