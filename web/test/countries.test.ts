import assert from 'node:assert/strict'
import { register } from 'node:module'
import { test } from 'node:test'
import 'naive-ui'
import type { Status } from '../src/types.ts'

register('./local-ts-resolver.mjs', import.meta.url)
Object.defineProperty(globalThis, 'document', { configurable: true, value: { documentElement: {} } })
const { countryName, flag } = await import('../src/utils/countries.ts').finally(() => {
  Reflect.deleteProperty(globalThis, 'document')
})
const { locale } = await import('../src/i18n.ts')
locale.value = 'en'

test('switching through connection countries tolerates malformed status codes and retains valid countries', () => {
  const status: Pick<Status, 'conn_countries'> = {
    conn_countries: { primary: 'FI', private: 'PRIVATE', malformed: 'A1', backup: 'nl' },
  }
  const expected = [
    { id: 'primary', flag: '🇫🇮', name: 'Finland' },
    { id: 'private', flag: '', name: 'PRIVATE' },
    { id: 'malformed', flag: '', name: 'A1' },
    { id: 'direct', flag: '', name: undefined },
    { id: 'backup', flag: '🇳🇱', name: 'Netherlands' },
  ]
  for (const selection of expected) {
    const code = status.conn_countries?.[selection.id]
    assert.equal(code ? countryName(code) : undefined, selection.name, selection.id)
    assert.equal(flag(code), selection.flag, selection.id)
  }
})
