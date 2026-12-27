import type { Config, Connection, DNSCheck, DNSConfig, Status, DiagnosticReport } from '../types'
// Only unchanged applied profiles are eligible for engine connectivity checks.
export function sameAppliedConnection(
  draft: Connection | undefined,
  applied: Connection | undefined,
): boolean {
  return (
    !!draft && !!applied && JSON.stringify(draft) === JSON.stringify(applied)
  )
}

// Only unchanged applied DNS settings are eligible for live DNS diagnostics.
export function sameAppliedDNS(
  draft: DNSConfig | undefined,
  applied: DNSConfig | undefined,
): boolean {
  return (
    !!draft && !!applied && JSON.stringify(draft) === JSON.stringify(applied)
  )
}

// Format a DNS check outcome without mislabeling non-zero RCODE replies as NOERROR.
export function dnsCheckStatusText(result: DNSCheck): string {
  if (result.error) return result.error
  return result.rcode === 0 ? 'NOERROR' : `RCODE ${result.rcode}`
}

export interface AppliedDNSCheckRunner {
  syncConfig: () => Promise<void>
  getSaved: () => string
  getDraftDNS: () => DNSConfig | undefined
  getApplied: () => Config | null
  probe: (config: Config) => Promise<DNSCheck>
  clear: () => void
  onResult: (result: DNSCheck) => void
  onError: (cause: unknown) => void
}

// Refresh the applied config before probing DNS and ignore stale replies or errors
// if the saved snapshot or draft DNS changes while the probe is in flight.
export async function runAppliedDNSCheck(
  runner: AppliedDNSCheckRunner,
): Promise<boolean> {
  runner.clear()
  const initialSaved = runner.getSaved()
  const initialDraft = JSON.stringify(runner.getDraftDNS())
  try {
    await runner.syncConfig()
  } catch (cause) {
    if (
      runner.getSaved() === initialSaved &&
      JSON.stringify(runner.getDraftDNS()) === initialDraft
    ) {
      runner.onError(cause)
    }
    return false
  }
  const applied = runner.getApplied()
  if (!applied) return false
  const draftDNS = runner.getDraftDNS()
  if (!sameAppliedDNS(draftDNS, applied.dns)) return false
  const snapshot = runner.getSaved()
  const dnsDefinition = JSON.stringify(draftDNS)
  const stillCurrent = () =>
    runner.getSaved() === snapshot &&
    JSON.stringify(runner.getDraftDNS()) === dnsDefinition
  try {
    const value = await runner.probe(applied)
    if (stillCurrent()) runner.onResult(value)
    return true
  } catch (cause) {
    if (stillCurrent()) runner.onError(cause)
    return false
  }
}

const diagnosticErrors: Record<string, string> = { disabled: 'conn.unavailable' }

// Map stable check failures to translation keys. Never echo transport text.
export function diagnosticErrorKey(cause: unknown): string {
  const code = cause instanceof Error ? cause.message : ''
  return diagnosticErrors[code] ?? 'ui.unavailable'
}
// Allowlist of machine results only: never copy display strings or raw errors
// from config, GeoIP download URLs, transport errors or source profiles.
export function safeDiagnosticsReport(
  status: Status | null,
  report: DiagnosticReport | null,
  connection: string,
  dirty: boolean,
  demo: boolean,
  dnsCheck: DNSCheck | null = null,
) {
  return {
    generated: new Date().toISOString(),
    demo,
    connection,
    draft_changes: dirty,
    status: status
      ? {
          mode: status.mode,
          firewall: status.firewall,
          geoip_loaded: status.geoip.loaded,
          restored: status.restored,
        }
      : null,
    dns_route_verified: false,
    dns_check:
      dnsCheck && !dnsCheck.demo
        ? {
            ok: !dnsCheck.error && dnsCheck.rcode === 0,
            rcode: dnsCheck.rcode,
            latency_ms: dnsCheck.latency_ms,
            error:
              dnsCheck.error || dnsCheck.rcode !== 0 ? 'check_failed' : undefined,
          }
        : null,
    checks: (report?.results ?? []).map((r) => ({
      kind: r.kind,
      ok: r.ok,
      checked: r.checked,
      latency_ms: r.latency_ms,
      bytes: r.bytes,
      error: r.ok ? undefined : 'check_failed',
    })),
  }
}
