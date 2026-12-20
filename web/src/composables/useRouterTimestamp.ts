import { computed } from 'vue'
import { store } from './store'
import {
  formatJournalTime,
  formatRouterTimestamp,
  resolveRouterZone,
  type ResolvedRouterZone,
} from '../utils/routerTimestamp'

// Resolve from the latest status rather than from the component's initial snapshot.
export const routerZone = computed<ResolvedRouterZone>(() => resolveRouterZone(store.state.status))

export function routerTimestamp(
  instant: string | number,
  kind: 'time' | 'date' | 'datetime',
  locale?: string,
  options?: Omit<Intl.DateTimeFormatOptions, 'timeZone' | 'timeZoneName'>,
): string {
  return formatRouterTimestamp(instant, kind, routerZone.value, locale, options)
}

// Keep Journal rows and grouped time ranges on the same locale and precision.
export function journalTime(instant: string, locale: string): string {
  return formatJournalTime(instant, routerZone.value, locale)
}
