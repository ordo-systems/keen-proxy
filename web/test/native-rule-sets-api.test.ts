import assert from 'node:assert/strict'
import { test } from 'node:test'
import { api, setUnauthorizedHandler } from '../src/api.ts'
import { api as demoAPI } from '../src/demo/api.ts'

const digest = 'a'.repeat(64)
const active = 'b'.repeat(64)
const root = '/api/native-rule-sets'
const original = new Uint8Array([0x53, 0x52, 0x53, 0x01, 0x00, 0xff, 0x0d, 0x0a])

test('native staging sends exact file bytes or a remote URL to the router', async (t) => {
  const file = new File([original], 'sample.srs', { type: 'application/x-srs' })
  const url = 'https://downloads.example/rules.srs'
  const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json({ digest }))
  assert.deepEqual(await api.stageNativeRuleSet(file), { digest })
  assert.deepEqual(await api.stageNativeRuleSet({ url }), { digest })

  const calls = fetch.mock.calls.map(call => call.arguments as unknown as [string, RequestInit])
  const [filePath, fileInit] = calls[0]!
  const [urlPath, urlInit] = calls[1]!
  assert.equal(filePath, `${root}/stage`)
  assert.equal(urlPath, filePath)
  assert.equal(fileInit.method, 'POST')
  assert.equal(urlInit.method, 'POST')
  assert.equal(fileInit.credentials, 'same-origin')
  assert.equal(new Headers(fileInit.headers).get('Content-Type'), 'application/octet-stream')
  assert.deepEqual(new Uint8Array(await (fileInit.body as Blob).arrayBuffer()), original)
  assert.equal(new Headers(urlInit.headers).get('Content-Type'), 'application/json')
  assert.deepEqual(JSON.parse(urlInit.body as string), { url })
})

test('refresh sends an empty POST and status keeps the active and pending revisions distinct', async (t) => {
  const rows = [
    { id: 'list-1', active_digest: active, active_rule_count: 7, pending_digest: digest, checked_at: 1700000200, active_at: 1700000000 },
    { id: 'list-2', active_digest: active, active_rule_count: 0 },
    { id: 'list-3', active_digest: active },
  ]
  const fetch = t.mock.method(globalThis, 'fetch', async (path: string, init: RequestInit) => {
    if (path === `${root}/list-1/refresh`) {
      assert.equal(init.method, 'POST')
      assert.equal(init.body, undefined)
      return new Response(null, { status: 204 })
    }
    assert.equal(path, root)
    assert.equal(init.method, 'GET')
    return Response.json(rows)
  })
  await api.refreshNativeRuleSet('list-1')
  assert.deepEqual(await api.nativeRuleSetStatuses(), rows)
  assert.equal(fetch.mock.callCount(), 2)
})

test('backup downloads the selected raw digest and can be staged again without re-encoding', async (t) => {
  t.mock.method(globalThis, 'fetch', async (path: string, init: RequestInit) => {
    if (path === `${root}/blob/${active}`) {
      assert.equal(init.method, 'GET')
      assert.equal(init.credentials, 'same-origin')
      return new Response(original, { headers: { 'Content-Type': 'application/octet-stream' } })
    }
    assert.equal(path, `${root}/stage`)
    assert.deepEqual(new Uint8Array(await (init.body as Blob).arrayBuffer()), original)
    return Response.json({ digest: active })
  })
  const backup = await api.nativeRuleSetBlob(active)
  assert.equal(backup.type, 'application/octet-stream')
  assert.deepEqual(await api.stageNativeRuleSet(backup), { digest: active })
})

test('a trusted-network refusal preserves the panel session; a retry uses a one-shot token', async (t) => {
  const unauthorized = t.mock.fn()
  setUnauthorizedHandler(unauthorized)
  t.after(() => setUnauthorizedHandler(() => {}))
  t.mock.method(globalThis, 'fetch', async (_path: string, init: RequestInit) => {
    const token = new Headers(init.headers).get('Authorization')
    if (!token) return Response.json({ error: 'Panel token required', code: 'panel_token_required' }, { status: 403 })
    assert.equal(token, 'Bearer one-shot')
    assert.equal(init.credentials, 'omit')
    assert.equal(init.redirect, 'error')
    return new Response(null, { status: 204 })
  })
  await assert.rejects(api.refreshNativeRuleSet('list-1'), { status: 403, code: 'panel_token_required' })
  assert.equal(unauthorized.mock.callCount(), 0)
  await api.refreshNativeRuleSet('list-1', 'one-shot')
})

test('an HTML response cannot be saved as an SRS backup', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => new Response('<html></html>', { headers: { 'Content-Type': 'text/html' } }))
  await assert.rejects(api.nativeRuleSetBlob(digest), /binary SRS file/)
})

test('the static demo performs no native downloads, uploads or refreshes', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => assert.fail('Unexpected fetch'))
  assert.equal(demoAPI.nativeRuleSetsAvailable, false)
  assert.deepEqual(await demoAPI.nativeRuleSetStatuses(), [])
  await assert.rejects(demoAPI.stageNativeRuleSet(new Blob([original])), /router/)
  await assert.rejects(demoAPI.stageNativeRuleSet({ url: 'https://example.test/list.srs' }), /router/)
  await assert.rejects(demoAPI.refreshNativeRuleSet('list-1'), /router/)
  await assert.rejects(demoAPI.nativeRuleSetBlob(active), /router/)
})
