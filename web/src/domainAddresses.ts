import { shallowRef, watchEffect } from 'vue'
import type { DomainAddress, DomainRecord } from './types'

export type DomainRecordState = 'active' | 'expired' | 'noUsableIPv4' | 'empty'

export interface DomainRecordDetail {
  record: DomainRecord
  state: DomainRecordState
}

// A missing had_addresses is an older backend: only remembered addresses prove the answer expired.
export function domainRecordState(record: DomainRecord, active: boolean, hadAddresses: boolean): DomainRecordState {
  if (active) return 'active'
  if (record.had_addresses === false) return 'noUsableIPv4'
  if (record.had_addresses || hadAddresses || record.addresses.length) return 'expired'
  return 'empty'
}

// The record snapshot can be frozen for a draft preview; visible addresses still expire in real time.
export function useCurrentDomainAddresses(visible: () => readonly (readonly DomainRecord[])[]) {
  const addresses = shallowRef<(DomainAddress & { name: string })[][]>([])
  watchEffect((cleanup) => {
    const rows = visible()
    let timer: ReturnType<typeof setTimeout> | undefined
    function refresh() {
      const now = Date.now()
      let next = Infinity
      addresses.value = rows.map(records => {
        const active: (DomainAddress & { name: string })[] = []
        for (const record of records) {
          for (const address of record.addresses) {
            const expiry = Date.parse(address.expires_at)
            if (expiry > now) {
              next = Math.min(next, expiry)
              active.push({ ...address, name: record.name })
            }
          }
        }
        return active
      })
      if (next !== Infinity) timer = setTimeout(refresh, Math.min(next - now, 2_147_483_647))
    }
    refresh()
    cleanup(() => clearTimeout(timer))
  })
  return addresses
}

// Pair every record with its per-name state and remember names that ever showed an address.
export function useDomainRecordDetails(visible: () => readonly (readonly DomainRecord[])[]) {
  const addresses = useCurrentDomainAddresses(visible)
  const history = new Set<string>()
  const details = shallowRef<DomainRecordDetail[][]>([])
  watchEffect(() => {
    const active = new Set(addresses.value.flat().map(address => address.name))
    const rows = visible()
    for (const records of rows) {
      for (const record of records) {
        if (record.had_addresses || record.addresses.length) history.add(record.name)
      }
    }
    details.value = rows.map(records => records.map(record => ({
      record,
      state: domainRecordState(record, active.has(record.name), history.has(record.name)),
    })))
  })
  return { addresses, details }
}
