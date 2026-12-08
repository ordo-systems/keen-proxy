import assert from 'node:assert/strict'
import { test } from 'node:test'
import { api } from '../src/api.ts'
import { setGeoSiteSelection } from '../src/nativeRuleSets.ts'
import type { Config, Group } from '../src/types.ts'

const url = 'https://example.test/geosite.dat'
const source = { name: 'GeoSite', url, geosite_tags: 'github,openai', digest: 'first' }

test('changing a GeoSite selection preserves other groups using the previous set', () => {
  const first: Group = { name: 'First', target: 'direct', entries: [] }
  const second: Group = { name: 'Second', target: 'tunnel', entries: [] }
  const config = { groups: [first, second] } as Config
  setGeoSiteSelection(config, first, source)
  setGeoSiteSelection(config, second, source)
  assert.deepEqual(first.native_rule_sets, second.native_rule_sets)
  assert.equal(config.native_rule_sets?.length, 1)
  setGeoSiteSelection(config, first, { ...source, geosite_tags: 'anthropic', digest: 'second' })
  assert.notDeepEqual(first.native_rule_sets, second.native_rule_sets)
  assert.equal(config.native_rule_sets?.length, 2)
  assert.equal(second.target, 'tunnel')
  setGeoSiteSelection(config, first)
  assert.equal(first.native_rule_sets, undefined)
  assert.deepEqual(config.native_rule_sets?.map(set => set.geosite_tags), ['github,openai'])
})

test('the panel previews and stages through the GeoSite endpoint', async (t) => {
  const requests: unknown[] = []
  t.mock.method(globalThis, 'fetch', async (path: string, init: RequestInit) => {
    assert.equal(path, '/api/native-rule-sets/geosite')
    assert.equal(init.method, 'POST')
    const body = JSON.parse(String(init.body))
    requests.push(body)
    return Response.json(body.tags ? { digest: 'first' } : { tags: ['github', 'openai'] })
  })
  assert.deepEqual(await api.geoSiteTags(url), { tags: ['github', 'openai'] })
  assert.deepEqual(await api.stageGeoSite(url, ['github']), { digest: 'first' })
  assert.deepEqual(requests, [{ url }, { url, tags: ['github'] }])
})
