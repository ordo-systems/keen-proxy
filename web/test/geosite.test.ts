import assert from 'node:assert/strict'
import { test } from 'node:test'
import { api } from '../src/api.ts'
import { createDemo } from '../src/demo/model.ts'
import {
  acceptsNativeRuleSets, geoSiteCatalogInUse, GeoSiteRequestStale, geoSiteSelectionForGroup, pruneUnusedGeoSite, removeNativeRuleSet, setGeoSiteCatalogURL,
  setGeoSiteSelection, setNativeRuleSetGroups, withCurrentGeoSiteRequest,
} from '../src/domain/nativeRuleSets.ts'
import type { Config, Group } from '../src/types.ts'

const url = 'https://example.test/geosite.dat'
const source = { name: 'GeoSite', url, geosite_tags: 'github,openai', digest: 'first' }

test('changing a GeoSite selection preserves other groups using the previous set', () => {
  const first: Group = { name: 'First', target: 'direct', entries: [] }
  const second: Group = { name: 'Second', target: 'tunnel', entries: [] }
  const config = { groups: [first, second], geosite_url: url } as Config
  setGeoSiteSelection(config, first, source)
  setGeoSiteSelection(config, second, { ...source, geosite_tags: 'openai,github' })
  assert.deepEqual(first.native_rule_sets, second.native_rule_sets)
  assert.equal(config.native_rule_sets?.length, 1)
  setGeoSiteSelection(config, first, { ...source, geosite_tags: 'anthropic', digest: 'second' })
  assert.notDeepEqual(first.native_rule_sets, second.native_rule_sets)
  assert.equal(config.native_rule_sets?.length, 2)
  assert.deepEqual(config.native_rule_sets?.map(set => set.url), [url, url])
  assert.equal(second.target, 'tunnel')
  setGeoSiteSelection(config, first)
  assert.equal(first.native_rule_sets, undefined)
  assert.deepEqual(config.native_rule_sets?.map(set => set.geosite_tags), ['github,openai'])
  setGeoSiteSelection(config, second)
  assert.equal(config.native_rule_sets, undefined)
  assert.equal(config.geosite_url, url)
})

test('a registered source cannot change or be removed while a selection exists', () => {
  const group: Group = { name: 'Work', target: 'direct', entries: [] }
  const config = { groups: [group] } as Config
  const nextURL = 'https://mirror.example.test/catalog.dat'
  assert.equal(setGeoSiteCatalogURL(config, url), true)
  assert.equal(setGeoSiteSelection(config, group, source), true)
  group.disabled = true
  const orphan = { ...source, id: 'orphan', geosite_tags: 'example' }
  config.native_rule_sets!.push(orphan)
  const before = [...config.native_rule_sets!]
  assert.equal(geoSiteCatalogInUse(config), true)
  assert.equal(setGeoSiteCatalogURL(config, nextURL), false)
  assert.equal(config.geosite_url, url)
  assert.equal(setGeoSiteCatalogURL(config, ''), false)
  assert.equal(config.geosite_url, url)
  assert.equal(setGeoSiteSelection(config, group, { ...source, url: nextURL }), false)
  assert.equal(geoSiteSelectionForGroup(config, group.name)?.url, url)
  assert.deepEqual(config.native_rule_sets, before)
  setGeoSiteSelection(config, group)
  assert.equal(setGeoSiteCatalogURL(config, nextURL), true)
  assert.equal(setGeoSiteCatalogURL(config, ''), true)
  assert.equal(config.geosite_url, undefined)
})

test('removing preset groups prunes a shared GeoSite set only after its last reference', () => {
  const groups: Group[] = ['first', 'second'].map(id => ({
    name: id, target: 'direct', entries: [],
    preset: { id, version: '1', base: [], auto_update: false },
  }))
  const ordinary = { id: 'ordinary', name: 'Ordinary SRS', digest: 'file' }
  const shared = { ...source, id: 'shared' }
  const draft = { groups, geosite_url: url, native_rule_sets: [ordinary, shared] } as Config
  for (const group of groups) group.native_rule_sets = [shared.id]

  draft.groups = groups.filter(group => group.preset?.id !== 'first')
  pruneUnusedGeoSite(draft)
  assert.deepEqual(draft.native_rule_sets, [ordinary, shared])
  assert.equal(setGeoSiteCatalogURL(draft, ''), false)

  draft.groups = draft.groups.filter(group => group.preset?.id !== 'second')
  pruneUnusedGeoSite(draft)
  assert.deepEqual(draft.native_rule_sets, [ordinary])
  assert.equal(draft.geosite_url, url)
  assert.equal(setGeoSiteCatalogURL(draft, 'https://mirror.example.test/catalog.dat'), true)
})

test('imported orphan GeoSite rows do not lock the catalog and are pruned only on change', () => {
  const ordinary = { id: 'ordinary', name: 'Ordinary SRS', digest: 'file' }
  const orphan = { ...source, id: 'orphan' }
  const group: Group = { name: 'Work', target: 'direct', entries: [], native_rule_sets: [ordinary.id] }

  for (const nextURL of ['https://mirror.example.test/catalog.dat', '']) {
    const draft = { groups: [group], geosite_url: url, native_rule_sets: [ordinary, orphan] } as Config
    assert.equal(geoSiteCatalogInUse(draft), false)
    assert.equal(setGeoSiteCatalogURL(draft, url), true)
    assert.equal(setGeoSiteCatalogURL(draft, 'http://example.test/catalog.dat'), false)
    assert.deepEqual(draft.native_rule_sets, [ordinary, orphan])

    assert.equal(setGeoSiteCatalogURL(draft, nextURL), true)
    assert.equal(draft.geosite_url, nextURL || undefined)
    assert.deepEqual(draft.native_rule_sets, [ordinary])
    assert.deepEqual(group.native_rule_sets, [ordinary.id])
  }
})

test('a late preview cannot change the cache for a different source or draft', async () => {
  let draft = { geosite_url: url }
  const firstDraft = draft
  let complete!: (tags: string[]) => void
  let cache: string[] | undefined
  const run = () => new Promise<string[]>(resolve => { complete = resolve })
  const preview = withCurrentGeoSiteRequest(() => draft === firstDraft && draft.geosite_url === url,
    run, tags => { cache = tags })
  draft.geosite_url = 'https://mirror.example.test/catalog.dat'
  complete(['github'])
  await assert.rejects(preview, GeoSiteRequestStale)
  assert.equal(cache, undefined)

  draft.geosite_url = url
  const replaced = withCurrentGeoSiteRequest(() => draft === firstDraft && draft.geosite_url === url,
    run, tags => { cache = tags })
  draft = { geosite_url: url }
  complete(['github'])
  await assert.rejects(replaced, GeoSiteRequestStale)
  assert.equal(cache, undefined)
})

test('a stale authorization reply cannot be retried on a new source', async () => {
  let matches = true
  let requests = 0
  let reject!: (error: Error) => void
  const request = () => {
    requests++
    return new Promise<void>((_, refuse) => { reject = refuse })
  }
  const preview = withCurrentGeoSiteRequest(() => matches, request, () => assert.fail('Unexpected catalog'))
  matches = false
  reject(new Error('panel_token_required'))
  await assert.rejects(preview, GeoSiteRequestStale)
  await assert.rejects(withCurrentGeoSiteRequest(() => matches, request, () => assert.fail('Unexpected retry')), GeoSiteRequestStale)
  assert.equal(requests, 1)
})

test('an active warning can still identify the applied selection after draft edits', () => {
  const group: Group = { name: 'Work', target: 'direct', entries: [] }
  const applied = { groups: [group], geosite_url: url } as Config
  setGeoSiteSelection(applied, group, source)
  const active = geoSiteSelectionForGroup(applied, group.name)!
  const draft = structuredClone(applied)
  setGeoSiteSelection(draft, draft.groups![0]!, { ...source, geosite_tags: 'anthropic', digest: 'next' })
  assert.notEqual(geoSiteSelectionForGroup(draft, group.name)?.id, active.id)
  assert.equal(geoSiteSelectionForGroup(applied, group.name)?.id, active.id)
})

test('Native SRS choices and selection helpers exclude FakeIP groups', () => {
  const group: Group = { name: 'Work', target: 'direct', entries: [], fake_ip: true }
  const config = { groups: [group], geosite_url: url } as Config
  assert.equal(acceptsNativeRuleSets(group), false)
  setNativeRuleSetGroups(config, 'srs', new Set([group]))
  assert.equal(setGeoSiteSelection(config, group, source), false)
  assert.equal(group.native_rule_sets, undefined)
  assert.equal(group.fake_ip, true)
})

test('editing visible Native SRS memberships preserves hidden FakeIP memberships until the set is removed', () => {
  const hidden: Group = { name: 'Legacy', target: 'direct', entries: [], fake_ip: true, native_rule_sets: ['srs'] }
  const visible: Group = { name: 'Work', target: 'direct', entries: [] }
  const config = { groups: [hidden, visible], native_rule_sets: [{ id: 'srs', name: 'SRS', digest: 'first' }] } as Config
  setNativeRuleSetGroups(config, 'srs', new Set([visible]))
  assert.deepEqual(visible.native_rule_sets, ['srs'])
  assert.deepEqual(hidden.native_rule_sets, ['srs'])

  removeNativeRuleSet(config, 'srs')
  assert.equal(config.native_rule_sets, undefined)
  assert.equal(visible.native_rule_sets, undefined)
  assert.equal(hidden.native_rule_sets, undefined)
  assert.equal(hidden.fake_ip, true)
})

test('demo payloads validate catalog URLs and reject retargeting a derived set', () => {
  const demo = createDemo()
  const draft = demo.config()
  for (const invalid of ['http://example.test/geosite.dat', 'https://user@example.test/geosite.dat', 'https://example.test:0/geosite.dat']) {
    assert.throws(() => demo.validate({ ...draft, geosite_url: invalid }), /geosite_url/)
  }
  draft.geosite_url = url
  assert.equal(demo.save(draft).geosite_url, url)
  const id = 'geosite-selection'
  draft.native_rule_sets = [{ ...source, id }]
  assert.throws(() => demo.validate({ ...draft, geosite_url: undefined }), /GeoSite source URL/)
  demo.save(draft)
  const nextURL = 'https://mirror.example.test/catalog.dat'
  assert.throws(() => demo.validate({ ...draft, geosite_url: nextURL }), /GeoSite source URL/)
  assert.throws(() => demo.save({ ...draft, geosite_url: nextURL, native_rule_sets: [{ ...source, id, url: nextURL }] }),
    /requires recreating them with new IDs/)
  assert.equal(demo.config().geosite_url, url)
})

test('demo Apply cannot convert a retained GeoSite ID to ordinary SRS under the same catalog', () => {
  const demo = createDemo()
  const id = 'geosite-selection'
  const applied = demo.save({ ...demo.config(), geosite_url: url, native_rule_sets: [{ ...source, id }] })
  const previous = demo.previous()
  const draft = structuredClone(applied)
  delete draft.native_rule_sets![0]!.geosite_tags

  assert.throws(() => demo.save(draft), /requires recreating them with new IDs/)
  assert.deepEqual(demo.config(), applied)
  assert.deepEqual(demo.previous(), previous)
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
