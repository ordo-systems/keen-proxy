import { computed } from 'vue'
import { store } from './store'
import type { RouterDST, RouterDSTRule } from './types'

function validOffset(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && Math.abs(value) < 1440
}

function validRule(rule: RouterDSTRule): boolean {
  if (!rule || ![rule.day, rule.month, rule.week, rule.weekday, rule.seconds].every(Number.isInteger)
    || Math.abs(rule.seconds) >= 7 * 86400) return false
  if (rule.kind === 'M')
    return rule.month >= 1 && rule.month <= 12 && rule.week >= 1 && rule.week <= 5 && rule.weekday >= 0 && rule.weekday <= 6
  if (rule.kind === 'J') return rule.day >= 1 && rule.day <= 365
  return rule.kind === 'N' && rule.day >= 0 && rule.day <= 365
}

// Compute the UTC instant from the calendar date and the pre-transition wall clock.
function transition(year: number, rule: RouterDSTRule, priorMinutes: number): number {
  const date = new Date(0)
  date.setUTCFullYear(year, 0, 1)
  if (rule.kind === 'M') {
    if (rule.week === 5) {
      date.setUTCMonth(rule.month, 0) // Last day of the requested month.
      date.setUTCDate(date.getUTCDate() - (date.getUTCDay() - rule.weekday + 7) % 7)
    } else {
      date.setUTCMonth(rule.month - 1)
      date.setUTCDate(1 + (rule.week - 1) * 7 + (rule.weekday - date.getUTCDay() + 7) % 7)
    }
  } else {
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0)
    const day = rule.kind === 'N' ? rule.day : rule.day - 1 + Number(leap && rule.day >= 60)
    date.setUTCDate(1 + day)
  }
  return date.getTime() + rule.seconds * 1000 - priorMinutes * 60_000
}

// Reuse the surrounding year's transitions for adjacent rows without retaining every year.
function seasonalOffset(rules: RouterDST): (date: Date) => number {
  const { standard_minutes: standard, daylight_minutes: daylight, start, end } = rules
  let cachedYear: number | undefined
  let transitions: { at: number; offset: number }[] = []
  return (date) => {
    const year = date.getUTCFullYear()
    if (cachedYear !== year) {
      const entries = []
      for (let y = year - 2; y <= year + 1; y++) {
        entries.push(
          { at: transition(y, start, standard), offset: daylight },
          { at: transition(y, end, daylight), offset: standard },
        )
      }
      // At the same instant, prefer the end of DST regardless of rule year.
      transitions = entries.sort((a, b) => b.at - a.at || Number(b.offset === standard) - Number(a.offset === standard))
      cachedYear = year
    }
    return transitions.find(({ at }) => at <= date.getTime())?.offset ?? standard
  }
}

// Resolve from the latest status rather than from the component's initial snapshot.
const routerZone = computed<string | ((date: Date) => number) | undefined>(() => {
  const { router_timezone: name, router_dst: dst, router_utc_offset_minutes: offset } = store.state.status ?? {}
  if (typeof name === 'string' && name && !/^[+-]/.test(name)) {
    try {
      new Intl.DateTimeFormat(undefined, { timeZone: name })
      return name
    } catch (error) {
      if (!(error instanceof RangeError)) throw error
    }
  }
  if (dst && validOffset(dst.standard_minutes) && validOffset(dst.daylight_minutes)
    && validRule(dst.start) && validRule(dst.end)) return seasonalOffset(dst)
  if (validOffset(offset)) return () => offset
})

// Format an ISO instant or epoch milliseconds using the caller's existing locale and shape.
// For numeric or POSIX offsets, shift a display-only copy and use UTC to avoid browser DST.
export function routerTimestamp(
  instant: string | number,
  kind: 'time' | 'date' | 'datetime',
  locale?: string,
  options?: Omit<Intl.DateTimeFormatOptions, 'timeZone' | 'timeZoneName'>,
): string {
  const zone = routerZone.value
  const date = new Date(instant)
  const offset = typeof zone === 'function' ? zone(date) : 0
  const display = offset ? new Date(date.getTime() + offset * 60_000) : date
  const format = zone ? { ...options, timeZone: typeof zone === 'string' ? zone : 'UTC' } : options
  if (kind === 'time') return display.toLocaleTimeString(locale, format)
  if (kind === 'date') return display.toLocaleDateString(locale, format)
  return display.toLocaleString(locale, format)
}
