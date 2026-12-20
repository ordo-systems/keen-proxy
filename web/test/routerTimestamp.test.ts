import assert from 'node:assert/strict'
import { test } from 'node:test'
import { formatJournalTime, formatRouterTimestamp, resolveRouterZone } from '../src/utils/routerTimestamp.ts'
import { formatBits, formatBytes, formatHHMM, type FormatTranslator } from '../src/utils/format.ts'

test('routerTimestamp resolves and formats router zones purely without store or Vue globals', () => {
  const sydney = resolveRouterZone({ router_timezone: 'Australia/Sydney', router_utc_offset_minutes: 600 })
  assert.equal(sydney, 'Australia/Sydney')
  assert.equal(formatJournalTime('2026-01-18T08:13:52Z', sydney, 'en-GB'), '19:13:52')
  assert.equal(formatHHMM(Date.parse('2026-07-18T08:13:52Z'), sydney), '18:13')

  const fixed = resolveRouterZone({ router_timezone: 'Invalid/Zone', router_utc_offset_minutes: -210 })
  assert.equal(typeof fixed, 'function')
  assert.equal(formatRouterTimestamp(Date.parse('2026-01-18T02:00:00Z'), 'date', fixed, 'en-GB'), '17/01/2026')
  assert.equal(formatHHMM(Date.parse('2026-01-18T02:00:00Z'), fixed), '22:30')
})

test('pure format helpers format units with an injected translator', () => {
  const translate: FormatTranslator = (key: string, params?: Record<string, string | number>) => {
    if (key === 'units.bytes') return 'B,KiB,MiB,GiB'
    return params ? `${key}:${params.n}` : key
  }
  assert.equal(formatBytes(0, translate), '0 B')
  assert.equal(formatBytes(1536, translate), '1.5 KiB')
  assert.equal(formatBits(2500, translate), 'units.kbps:2.5')
})
