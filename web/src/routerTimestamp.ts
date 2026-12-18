import { computed } from 'vue'
import { store } from './store'

// Resolve from the latest status rather than from the component's initial snapshot.
const routerZone = computed(() => {
  const name = store.state.status?.router_timezone
  if (typeof name === 'string' && name && !/^[+-]/.test(name)) {
    try {
      new Intl.DateTimeFormat(undefined, { timeZone: name })
      return { timeZone: name, shift: 0 }
    } catch (error) {
      if (!(error instanceof RangeError)) throw error
    }
  }
  const offset = store.state.status?.router_utc_offset_minutes
  if (typeof offset === 'number' && Number.isInteger(offset) && Math.abs(offset) < 1440)
    return { timeZone: 'UTC', shift: offset * 60_000 }
})

// Format an ISO instant or epoch milliseconds using the caller's existing locale and shape.
// For fixed offsets, shift a display-only copy and use UTC to avoid applying browser DST.
export function routerTimestamp(
  instant: string | number,
  kind: 'time' | 'date' | 'datetime',
  locale?: string,
  options?: Omit<Intl.DateTimeFormatOptions, 'timeZone' | 'timeZoneName'>,
): string {
  const zone = routerZone.value
  const date = new Date(instant)
  const display = zone?.shift ? new Date(date.getTime() + zone.shift) : date
  const format = zone ? { ...options, timeZone: zone.timeZone } : options
  if (kind === 'time') return display.toLocaleTimeString(locale, format)
  if (kind === 'date') return display.toLocaleDateString(locale, format)
  return display.toLocaleString(locale, format)
}
