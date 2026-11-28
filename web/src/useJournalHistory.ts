import { computed, ref, type Ref } from 'vue'
import { appendJournalPage, isRemoteQUICCancel } from './journal.ts'
import type { JournalEntry, JournalKind, JournalPage } from './types.ts'

// Keep the server's history boundary independent of the live display order.
export function useJournalHistory(
  limit: Readonly<Ref<number>>,
  kind: () => JournalKind,
  fetchPage: (before: number | undefined, hideQUICCancel: '1' | undefined) => Promise<JournalPage>,
  reportError: (error: Error) => void,
) {
  const entries = ref<JournalEntry[]>([])
  const facets = ref<Record<string, string[]>>({})
  const hasMore = ref(false)
  const needsRefresh = ref(false)
  const loading = ref(false)
  const missed = ref(0)
  const hideQUICCancel = ref(true)
  const hidesCancel = computed(() => kind() === 'system' && hideQUICCancel.value)
  let loadSequence = 0
  let liveCapacity = limit.value
  let olderCapacity: number | undefined
  let historyCursor: number | undefined
  let refresh: { live: Map<number, JournalEntry>; overflow: boolean } | undefined

  function requireFirstPage() {
    historyCursor = undefined
    hasMore.value = false
    needsRefresh.value = true
  }

  function checkHistoryBoundary() {
    if (historyCursor !== undefined && !entries.value.some(row => row.id === historyCursor)) {
      requireFirstPage()
    }
  }

  function invalidate() {
    loadSequence++
    refresh = undefined
    olderCapacity = undefined
    loading.value = false
  }

  async function load(more = false) {
    if (more && (loading.value || !hasMore.value || historyCursor === undefined)) return
    const before = more ? historyCursor : undefined
    const missedAtStart = missed.value
    if (!more) {
      requireFirstPage()
      needsRefresh.value = false
    }
    const seq = ++loadSequence
    const capacity = Math.max(limit.value, entries.value.length)
    olderCapacity = more ? capacity + limit.value : undefined
    const pending = more ? undefined : { live: new Map<number, JournalEntry>(), overflow: false }
    refresh = pending
    loading.value = true
    try {
      const page = await fetchPage(before, hidesCancel.value ? '1' : undefined)
      if (seq !== loadSequence) return
      const merged = more
        ? appendJournalPage(entries.value, page.entries)
        : pending?.live.size
          ? appendJournalPage([...pending.live.values()], page.entries)
          : page.entries
      if (pending?.overflow) {
        // SSE may omit IDs. Never use a retained live row as a history cursor.
        entries.value = merged.slice(0, limit.value)
        requireFirstPage()
      } else {
        entries.value = merged
        historyCursor = page.entries.at(-1)?.id ?? before
        hasMore.value = page.has_more
      }
      liveCapacity = Math.max(limit.value, entries.value.length + limit.value)
      facets.value = page.facets
      if (!more) missed.value -= missedAtStart
    } catch (e) {
      if (seq === loadSequence) {
        if (more && entries.value.length > capacity) {
          entries.value = entries.value.slice(0, capacity)
          checkHistoryBoundary()
        }
        if (!more) requireFirstPage()
        reportError(e as Error)
      }
    } finally {
      if (seq === loadSequence) {
        olderCapacity = undefined
        refresh = undefined
        loading.value = false
      }
    }
  }

  async function setHideQUICCancel(hide: boolean) {
    if (hide === hideQUICCancel.value) return
    hideQUICCancel.value = hide
    if (kind() !== 'system') return
    if (hide) entries.value = entries.value.filter(entry => !isRemoteQUICCancel(entry))
    await load()
  }

  // A reconnect may follow a daemon restart with a new journal ID sequence.
  function reconnect(live: boolean) {
    invalidate()
    requireFirstPage()
    if (live) {
      entries.value = []
      return load()
    }
  }

  function resume() {
    if (missed.value || needsRefresh.value) return load()
  }

  // Return true for genuinely new visible rows so callers can highlight them.
  function receive(entry: JournalEntry, live: boolean) {
    if (hidesCancel.value && isRemoteQUICCancel(entry)) return false
    const rows = entries.value
    let i = 0
    let end = rows.length
    while (i < end) {
      const mid = (i + end) >>> 1
      if (rows[mid]!.id > entry.id) i = mid + 1
      else end = mid
    }
    if (live && refresh) {
      // Keep only entries accepted by the current view after the request began.
      // A burst keeps only the newest IDs, even if SSE delivery is out of order.
      const buffered = refresh.live.get(entry.id)
      if (!buffered || (entry.count ?? 1) >= (buffered.count ?? 1)) refresh.live.set(entry.id, entry)
      if (refresh.live.size > limit.value) {
        let oldest = entry.id
        for (const id of refresh.live.keys()) oldest = Math.min(oldest, id)
        refresh.live.delete(oldest)
        refresh.overflow = true
      }
    }
    if (rows[i]?.id === entry.id) {
      if ((entry.count ?? 1) >= (rows[i]!.count ?? 1)) rows[i] = entry
      return false
    }
    if (!live) {
      missed.value++
      return false
    }
    let capacity = olderCapacity ?? Math.max(limit.value, liveCapacity)
    if (olderCapacity !== undefined && entries.value.length >= olderCapacity) {
      capacity = olderCapacity - limit.value
      requireFirstPage()
      invalidate()
    }
    const visible = i < capacity
    if (!refresh && olderCapacity === undefined && historyCursor === undefined && rows.length >= capacity) requireFirstPage()
    if (!visible && rows.length <= capacity) return false
    const next = rows.slice(0, visible ? capacity - 1 : capacity)
    if (visible) next.splice(i, 0, entry)
    entries.value = next
    if (rows.length >= capacity && olderCapacity === undefined) checkHistoryBoundary()
    return visible
  }

  return { entries, facets, hasMore, needsRefresh, loading, missed, hideQUICCancel, setHideQUICCancel, load, receive, invalidate, reconnect, resume }
}
