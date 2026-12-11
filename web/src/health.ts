import { computed, onScopeDispose, ref } from 'vue'

// Last HTTP probe result, with an ISO check time and latency in milliseconds.
export interface ProbeHealth {
  ok: boolean
  unknown?: boolean
  checked: string
  since?: string
  latency_ms: number
  error?: string
  probe_error?: string
  probe_checked?: string
}

// Report whether an ISO probe timestamp is present and not a Go zero time.
export function hasProbeTime(iso?: string): boolean {
  return !!iso && !iso.startsWith('0001') && Number.isFinite(Date.parse(iso))
}

// Expire old or future-skewed probes before interpreting their success flag.
// An inconclusive latest probe (unknown: true) always takes precedence over
// freshness and the last confirmed ok flag.
export function healthState(health: ProbeHealth | null | undefined, interval = 15, now = Date.now()): 'unknown' | 'stale' | 'up' | 'down' {
  if (!health || health.unknown || !hasProbeTime(health.checked)) return 'unknown'
  if (Math.abs(now - Date.parse(health.checked)) > Math.max(30, interval * 3 + 20) * 1000) return 'stale'
  return health.ok ? 'up' : 'down'
}

// Tick independently of successful API polls so cached green results expire offline.
export function useHealthState(health: () => ProbeHealth | null | undefined, interval: () => number | undefined) {
  const now = ref(Date.now())
  const timer = setInterval(() => { now.value = Date.now() }, 1000)
  onScopeDispose(() => clearInterval(timer))
  return computed(() => healthState(health(), interval(), now.value))
}
