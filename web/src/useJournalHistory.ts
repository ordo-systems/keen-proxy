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
  const unread = ref(new Set<number>())
  const missed = computed(() => unread.value.size)
  const unreadOverflow = ref(false)
  const hideQUICCancel = ref(true)
  const hidesCancel = computed(() => kind() === 'system' && hideQUICCancel.value)
  let loadSequence = 0
  let liveCapacity = limit.value
  let olderCapacity: number | undefined
  let historyCursor: number | undefined
  let awaitingStreamPage = false
  let pausedGap = false
  let refresh: {
    updates: Map<number, { entry: JournalEntry; insert: boolean; unread: boolean }>
    overflow: boolean
    lostUnread: boolean
  } | undefined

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
    if (!more) {
      requireFirstPage()
      needsRefresh.value = false
    }
    const seq = ++loadSequence
    const capacity = Math.max(limit.value, entries.value.length)
    olderCapacity = more ? capacity + limit.value : undefined
    const pending: typeof refresh = more ? undefined : { updates: new Map(), overflow: false, lostUnread: false }
    refresh = pending
    loading.value = true
    try {
      const page = await fetchPage(before, hidesCancel.value ? '1' : undefined)
      if (seq !== loadSequence) return
      const updates: JournalEntry[] = []
      if (pending?.updates.size) {
        const pageIDs = new Set(page.entries.map(row => row.id))
        for (const { entry, insert } of pending.updates.values()) {
          if (insert || pageIDs.has(entry.id)) updates.push(entry)
        }
      }
      const merged = more
        ? appendJournalPage(entries.value, page.entries)
        : updates.length ? appendJournalPage(updates, page.entries) : page.entries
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
      if (!more && pending) {
        const reconcile = awaitingStreamPage
        awaitingStreamPage = false
        unread.value.clear()
        pausedGap = pending.overflow
        const shown = new Set(entries.value.map(row => row.id))
        for (const { entry, insert, unread: unseen } of pending.updates.values()) {
          if (insert || !unseen || shown.has(entry.id)) continue
          if (reconcile) pausedGap = true
          else unread.value.add(entry.id)
        }
        // Evicted IDs may already be in history, so the retained count is only a lower bound.
        unreadOverflow.value = !reconcile && pending.lostUnread
      }
    } catch (e) {
      if (seq === loadSequence) {
        if (more && entries.value.length > capacity) {
          entries.value = entries.value.slice(0, capacity)
          checkHistoryBoundary()
        }
        if (!more) {
          if (awaitingStreamPage && pending) {
            // Keep live delivery going, but do not paginate from an SSE-only window.
            const liveRows = [...pending.updates.values()].filter(update => update.insert).map(update => update.entry)
            entries.value = liveRows.sort((a, b) => b.id - a.id)
            facets.value = {}
            liveCapacity = limit.value
            awaitingStreamPage = false
          }
          requireFirstPage()
        }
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

  // A different journal must not inherit rows, facets, or unread events.
  function switchJournal() {
    entries.value = []
    facets.value = {}
    unread.value.clear()
    unreadOverflow.value = false
    pausedGap = false
    liveCapacity = limit.value
    awaitingStreamPage = false
    return load()
  }

  // The subscription does not replay. Reconcile every open against page one;
  // IDs from a previous connection may belong to a different daemon instance.
  function reconnect(loadNow: boolean) {
    invalidate()
    awaitingStreamPage = true
    unread.value.clear()
    unreadOverflow.value = false
    pausedGap = !loadNow
    requireFirstPage()
    if (loadNow) return load()
  }

  function resume() {
    if (awaitingStreamPage || missed.value || pausedGap || needsRefresh.value) return load()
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
    const existing = !awaitingStreamPage && rows[i]?.id === entry.id ? rows[i] : undefined
    if (refresh) {
      // Paused repeats may update returned rows but must not insert new rows.
      const buffered = refresh.updates.get(entry.id)
      const latest = existing && (existing.count ?? 1) > (entry.count ?? 1) ? existing : entry
      refresh.updates.set(entry.id, {
        entry: buffered && (buffered.entry.count ?? 1) > (latest.count ?? 1) ? buffered.entry : latest,
        insert: live || buffered?.insert === true,
        unread: (!live && !existing) || buffered?.unread === true,
      })
      if (refresh.updates.size > limit.value) {
        let oldest = entry.id
        for (const id of refresh.updates.keys()) oldest = Math.min(oldest, id)
        const evicted = refresh.updates.get(oldest)!
        refresh.lostUnread ||= evicted.unread && !evicted.insert
        refresh.updates.delete(oldest)
        refresh.overflow = true
      }
    }
    if (existing) {
      if ((entry.count ?? 1) >= (existing.count ?? 1)) rows[i] = entry
      return false
    }
    if (!live) {
      if (!awaitingStreamPage && !unread.value.has(entry.id)) {
        if (unread.value.size >= limit.value) unreadOverflow.value = true
        else unread.value.add(entry.id)
      }
      return false
    }
    // Keep the last snapshot readable, but never merge new stream IDs into it.
    if (awaitingStreamPage) return false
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

  return { entries, facets, hasMore, needsRefresh, loading, missed, unreadOverflow, hideQUICCancel, setHideQUICCancel, load, receive, invalidate, reconnect, resume, switchJournal }
}
