// Locale- and router-timezone-bound formatting wrappers for views and charts.
import { t } from '../i18n'
import { formatAgo, formatBits, formatBytes, formatDuration, formatHHMM, mbit } from '../utils/format'
import { routerZone } from './useRouterTimestamp'

export { mbit }

export function bytes(n: number): string {
  return formatBytes(n, t)
}

export function bits(bps: number): string {
  return formatBits(bps, t)
}

export function hhmm(ms: number): string {
  return formatHHMM(ms, routerZone.value)
}

export function ago(ms: number): string {
  return formatAgo(ms, t)
}

export function duration(fromIso: string): string {
  return formatDuration(fromIso, t)
}
