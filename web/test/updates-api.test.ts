import assert from 'node:assert/strict'
import { test } from 'node:test'
import { api, ApiError, setUnauthorizedHandler } from '../src/api.ts'
import { canMigrateToPackage, prepareReleaseConfirmation } from '../src/updateConfirmation.ts'
import { updatePanelMode } from '../src/updatePanel.ts'
import type { UpdateStatus } from '../src/types.ts'

test('update commands use the session and send the confirmed release tag', async (t) => {
  const calls: { url: string; method?: string; credentials?: string; body: unknown }[] = []
  const status = {
    available: true,
    current: 'v0.3.0',
    latest: 'v0.4.0',
    prefs: { enabled: false, time: '03:00' },
  }
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    calls.push({ url, method: init.method, credentials: init.credentials, body: init.body && JSON.parse(String(init.body)) })
    return Response.json(status)
  })
  assert.deepEqual(await api.updates(), status)
  await api.checkUpdates()
  await api.saveUpdatePreferences({ enabled: true, time: '04:30' })
  await api.installUpdate({ rollback: false, target: 'v0.4.0' })
  await api.installUpdate({ rollback: true, target: 'v0.2.0' })
  assert.deepEqual(calls, [
    { url: '/api/updates', method: 'GET', credentials: 'same-origin', body: undefined },
    { url: '/api/updates/check', method: 'POST', credentials: 'same-origin', body: {} },
    { url: '/api/updates/preferences', method: 'PUT', credentials: 'same-origin', body: { enabled: true, time: '04:30' } },
    { url: '/api/updates/install', method: 'POST', credentials: 'same-origin', body: { rollback: false, target: 'v0.4.0' } },
    { url: '/api/updates/install', method: 'POST', credentials: 'same-origin', body: { rollback: true, target: 'v0.2.0' } },
  ])
})

test('only an explicitly confirmed opt-in is sent with the checked release', async (t) => {
  const status: UpdateStatus = {
    available: true,
    current: 'v0.3.0',
    latest: 'v0.4.0',
    checked_at: '2026-07-26T14:00:00Z',
    package_migration_available: true,
    prefs: { enabled: false, time: '03:00' },
  }
  const requests: unknown[] = []
  t.mock.method(globalThis, 'fetch', async (_url: string, init: RequestInit) => {
    requests.push(JSON.parse(String(init.body)))
    return Response.json(status)
  })
  const target = { rollback: false, target: 'v0.4.0' }
  const confirmation = () => prepareReleaseConfirmation(status, target, api.installUpdate)

  const cancelled = confirmation()
  cancelled.setMigration(true)
  assert.deepEqual(requests, [], 'checking the box does not submit anything')

  await confirmation().confirm()
  const accepted = confirmation()
  accepted.setMigration(true)
  await accepted.confirm()
  const unchecked = confirmation()
  unchecked.setMigration(true)
  unchecked.setMigration(false)
  await unchecked.confirm()

  assert.deepEqual(requests, [target, { ...target, migrate_to_package: true }, target])
})

test('only an eligible, checked release can offer migration', () => {
  const target = { rollback: false, target: 'v0.4.0' }
  const status: UpdateStatus = {
    available: true,
    latest: target.target,
    checked_at: '2026-07-26T14:00:00Z',
    package_migration_available: true,
    prefs: { enabled: false, time: '03:00' },
  }
  assert.equal(canMigrateToPackage(status, target), true)
  for (const override of [
    { package_migration_available: undefined }, { checked_at: undefined }, { check_failed: true },
    { demo: true }, { package_managed: true }, { package_transaction_pending: true },
    { available: false }, { latest: 'v0.5.0' },
  ]) {
    assert.equal(canMigrateToPackage({ ...status, ...override }, target), false)
  }
  assert.equal(canMigrateToPackage(status, { ...target, rollback: true }), false)
})

test('a pending package transaction opens recovery even without installer access or a job', async (t) => {
  const pending: UpdateStatus = {
    available: false,
    package_transaction_pending: true,
    prefs: { enabled: false, time: '03:00' },
  }
  t.mock.method(globalThis, 'fetch', async () => Response.json(pending))
  const status = await api.updates()
  assert.equal(updatePanelMode(status), 'recovery')
  assert.equal(updatePanelMode({ ...status, package_managed: true }), 'recovery')
  assert.equal(updatePanelMode({ ...status, available: true, latest: 'v0.4.0', previous: 'v0.2.0' }), 'recovery')
})

test('a running migration keeps progress, then offers recovery on failure or package guidance on success', () => {
  const pending: UpdateStatus = {
    available: false,
    package_managed: true,
    package_transaction_pending: true,
    prefs: { enabled: false, time: '03:00' },
    job: { state: 'running', target: 'v0.4.0' },
  }
  assert.equal(updatePanelMode(pending), 'transaction-running')
  assert.equal(updatePanelMode({ ...pending, package_managed: false }), 'transaction-running')
  assert.equal(updatePanelMode({ ...pending, job: { state: 'failed', target: 'v0.4.0' } }), 'recovery')
  assert.equal(updatePanelMode({
    ...pending, package_transaction_pending: false, job: { state: 'success', target: 'v0.4.0' },
  }), 'package-managed')
})

test('a token challenge for an update can be handled in place', async (t) => {
  setUnauthorizedHandler(() => assert.fail('A token challenge should keep the settings page open'))
  t.after(() => setUnauthorizedHandler(() => {}))
  t.mock.method(globalThis, 'fetch', async () => Response.json({ error: 'token required' }, { status: 403 }))
  await assert.rejects(api.installUpdate({ rollback: false, target: 'v0.4.0' }), (error) => {
    assert.ok(error instanceof ApiError)
    assert.equal(error.status, 403)
    assert.equal(error.message, 'token required')
    return true
  })
})

test('an older daemon without an update route returns a detectable 404', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => new Response('404 page not found\n', { status: 404 }))
  await assert.rejects(api.updates(), (error) => {
    assert.ok(error instanceof ApiError)
    assert.equal(error.status, 404)
    assert.equal(error.message, 'HTTP 404')
    return true
  })
})

test('an empty server error still shows the HTTP status', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => Response.json({ error: '' }, { status: 503 }))
  await assert.rejects(api.updates(), { status: 503, message: 'HTTP 503' })
})

test('a rejected token retry stays local but an expired session requests login', async (t) => {
  const signIn = t.mock.fn()
  setUnauthorizedHandler(signIn)
  t.after(() => setUnauthorizedHandler(() => {}))
  t.mock.method(globalThis, 'fetch', async () => Response.json({ error: 'invalid token' }, { status: 401 }))
  await assert.rejects(api.login('wrong-token'), { status: 401 })
  assert.equal(signIn.mock.callCount(), 0)
  await assert.rejects(api.updates(), { status: 401 })
  assert.equal(signIn.mock.callCount(), 1)
})
