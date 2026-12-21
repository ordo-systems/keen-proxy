import assert from 'node:assert/strict'
import { test } from 'node:test'
import { api, ApiError, setUnauthorizedHandler } from '../src/api.ts'
import { api as demoAPI } from '../src/demo/api.ts'
import { createDemoUpdates } from '../src/demo/updates.ts'
import { canMigrateToPackage, installWithMigrationPreference, migrationPreferred, migrationPrereqIssue, migrationUnsupported, releaseSelection, saveMigrationChoice } from '../src/domain/updateConfirmation.ts'
import { updateActionAvailable, updateJobMessage, updatePanelMode, updatesAvailable } from '../src/domain/updatePanel.ts'
import en from '../src/locales/en.ts'
import ru from '../src/locales/ru.ts'
import type { EntwarePackageDiagnostics, UpdateInstallerLog, UpdateStatus } from '../src/types.ts'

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

test('raw migration defaults on and a manual opt-out is saved before install without enabling the schedule', async (t) => {
  const status: UpdateStatus = {
    available: true,
    current: 'v0.3.0',
    latest: 'v0.4.0',
    checked_at: '2026-07-26T14:00:00Z',
    package_migration_available: true,
    prefs: { enabled: false, time: '03:00' },
  }
  const requests: object[] = []
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    if (init.body) {
      const body = JSON.parse(String(init.body))
      requests.push({ url, body })
      if (url.endsWith('/preferences')) status.prefs = body
    }
    return Response.json(status)
  })
  const target = { rollback: false, target: 'v0.4.0' }
  assert.equal(migrationPreferred(status.prefs), true)
  assert.equal(migrationPreferred({ ...status.prefs, migrate_to_package: false }), false, 'explicit raw installs show an unchecked first display')
  await installWithMigrationPreference(releaseSelection(status, target, true)!, { expected: true, selected: true }, status, api.saveUpdatePreferences, api.installUpdate)
  await installWithMigrationPreference(releaseSelection(status, target, false)!, { expected: true, selected: false }, status, api.saveUpdatePreferences, api.installUpdate)
  assert.equal(migrationPreferred((await api.updates()).prefs), false)
  await saveMigrationChoice({ expected: false, selected: true }, status, api.saveUpdatePreferences)
  assert.deepEqual(releaseSelection(status, target, migrationPreferred(status.prefs)), { ...target, migrate_to_package: true })
  assert.deepEqual(requests, [
    { url: '/api/updates/install', body: { ...target, migrate_to_package: true } },
    { url: '/api/updates/preferences', body: { enabled: false, time: '03:00', migrate_to_package: false } },
    { url: '/api/updates/install', body: { ...target, migrate_to_package: false } },
    { url: '/api/updates/preferences', body: { enabled: false, time: '03:00', migrate_to_package: true } },
  ])
})

test('a failed attempt to save the migration choice cannot start an install', async () => {
  await assert.rejects(installWithMigrationPreference(
    { target: 'v0.4.0', rollback: false, migrate_to_package: false },
    { expected: true, selected: false },
    { available: true, prefs: { enabled: true, time: '04:30' } },
    async prefs => {
      assert.deepEqual(prefs, { enabled: true, time: '04:30', migrate_to_package: false })
      throw new ApiError(403, 'token required')
    },
    async () => assert.fail('should not start an update until saving the preference succeeds'),
  ), { status: 403 })
})

test('a stale migration snapshot cannot write preferences or install after authorization', async () => {
  for (const expected of [true, false]) {
    const updated: UpdateStatus = {
      available: true, prefs: { enabled: false, time: '03:00', migrate_to_package: !expected },
    }
    const noSave = async () => assert.fail('must not overwrite the newer saved choice')
    for (const selected of [true, false]) {
      const choice = { expected, selected }
      assert.equal(await saveMigrationChoice(choice, updated, noSave), false)
      assert.equal(await installWithMigrationPreference(
        { target: 'v0.4.0', rollback: false, migrate_to_package: selected },
        choice, updated, noSave, async () => assert.fail('must reconfirm before installing'),
      ), false)
    }
  }
})

test('authorization after a successful preference save retries only install unless the choice changed again', async () => {
  let state: UpdateStatus = { available: true, prefs: { enabled: false, time: '03:00' } }
  const choice = { expected: true, selected: false }
  const selection = { target: 'v0.4.0', rollback: false, migrate_to_package: false }
  const save = async (prefs: UpdateStatus['prefs']) => (state = { ...state, prefs })
  await assert.rejects(installWithMigrationPreference(selection, choice, state, save, async () => {
    throw new ApiError(403, 'token required')
  }), { status: 403 })
  assert.equal(state.prefs.migrate_to_package, false)

  const noSave = async () => assert.fail('must not resave after authorization')
  assert.equal(await installWithMigrationPreference(selection, choice, state, noSave, async request => {
    assert.deepEqual(request, selection)
  }), true)

  state.prefs.migrate_to_package = true
  assert.equal(await installWithMigrationPreference(selection, choice, state, noSave, async () => {
    assert.fail('must reconfirm after the preference changes again')
  }), false)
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
    { package_managed: true }, { package_transaction_pending: true },
    { available: false }, { latest: 'v0.5.0' },
  ]) {
    assert.equal(canMigrateToPackage({ ...status, ...override }, target), false)
  }
  assert.equal(canMigrateToPackage(status, { ...target, rollback: true }), false)
  assert.equal(releaseSelection({ ...status, package_migration_available: false }, target, true), undefined, 'no silent fallback to a raw install')
  assert.deepEqual(releaseSelection({ ...status, package_migration_available: false }, target, false), { ...target, migrate_to_package: false })
})

test('a platform without package support stays raw and never asks to check again', async () => {
  const target = { rollback: false, target: 'v0.4.0' }
  const status: UpdateStatus = {
    available: true,
    latest: target.target,
    checked_at: '2026-07-26T14:00:00Z',
    package_migration_available: false,
    package_migration_unsupported: true,
    prefs: { enabled: false, time: '03:00', migrate_to_package: false },
  }
  assert.equal(migrationUnsupported(status), true)
  assert.equal(migrationUnsupported({ ...status, package_migration_unsupported: undefined }), false,
    'an older daemon without the capability flag keeps the existing behavior')
  assert.equal(canMigrateToPackage(status, target), false)
  assert.equal(canMigrateToPackage({ ...status, package_migration_available: true }, target), false)
  assert.equal(releaseSelection(status, target, true), undefined)
  assert.deepEqual(releaseSelection(status, target, false), { ...target, migrate_to_package: false })
  assert.equal(await saveMigrationChoice({ expected: false, selected: true }, status, async () => {
    assert.fail('must not save package migration on an unsupported platform')
  }), false)
})

test('managed updates share the release target, without migration or rollback', () => {
  const target = { rollback: false, target: 'v0.4.0' }
  const status: UpdateStatus = {
    available: true, package_managed: true, latest: target.target, previous: 'v0.2.0',
    prefs: { enabled: true, time: '03:00' },
  }
  assert.equal(updatePanelMode(status), 'package-managed')
  assert.equal(updatePanelMode({ ...status, available: false }), 'unavailable')
  assert.deepEqual(releaseSelection(status, target, true), target)
  assert.equal(releaseSelection(status, { target: status.previous!, rollback: true }, false), undefined)
  assert.equal(releaseSelection({ ...status, package_transaction_pending: true }, target, false), undefined)
  assert.equal(releaseSelection({ ...status, job: { state: 'running', target: target.target } }, target, false), undefined)
})

test('a successful update alert stays generic when the installed version differs from the target', () => {
  const status: UpdateStatus = {
    available: true,
    current: 'v1.2.5',
    package_managed: true,
    prefs: { enabled: false, time: '03:00' },
    job: { state: 'success', target: 'v1.2.4' },
  }
  const message = updateJobMessage(status)
  assert.deepEqual(message, { key: 'updates.job.success', params: {} })
  assert.deepEqual(message?.params, {}, 'success must not assert the requested target')
  for (const messages of [en, ru]) {
    assert.ok(!messages.updates.job.success.includes('{'), `${messages.languageName}: success alert must not interpolate a version`)
    assert.ok(!messages.updates.job.success.includes(status.job!.target))
    assert.ok(!messages.updates.job.success.includes(status.current!))
    for (const state of ['running', 'failed'] as const) {
      const alert = updateJobMessage({ ...status, job: { state, target: 'v1.2.4' } })
      assert.deepEqual(alert, { key: `updates.job.${state}`, params: { version: 'v1.2.4' } })
      assert.ok(messages.updates.job[state].includes('{version}'), `${messages.languageName}: ${state} alert names the requested target`)
    }
    assert.deepEqual(updateJobMessage({
      ...status, demo: true, job: { state: 'running', target: 'v1.2.4' },
    }), { key: 'updates.demoRunning', params: { version: 'v1.2.4' } })
  }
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

test('a running migration keeps progress, then offers recovery on failure or routine package updates on success', () => {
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
    ...pending, available: true, package_transaction_pending: false, job: { state: 'success', target: 'v0.4.0' },
  }), 'package-managed')
})

test('a migration preference error takes precedence over unavailable, but never over a pending package transaction', async (t) => {
  const blocked: UpdateStatus = {
    available: false, migration_preference_error: true,
    prefs: { enabled: false, time: '04:00' },
  }
  t.mock.method(globalThis, 'fetch', async () => Response.json(blocked))
  const status = await api.updates()
  assert.equal(updatePanelMode(status), 'migration-preference-error')
  assert.equal(updatePanelMode({ ...status, migration_preference_error: false }), 'unavailable')
  assert.equal(updatePanelMode({ ...status, package_transaction_pending: true }), 'recovery')
  assert.equal(updatePanelMode({
    ...status, package_transaction_pending: true, job: { state: 'running', target: 'v0.4.0' },
  }), 'transaction-running')
})

test('a migration preference error blocks update actions even with cached release and availability flags', async () => {
  const selection = { target: 'v0.4.0', rollback: false }
  const oldRelease = { target: 'v0.2.0', rollback: true }
  const status: UpdateStatus = {
    available: true, migration_preference_error: true, package_migration_available: true,
    latest: selection.target, previous: oldRelease.target, checked_at: '2026-07-26T14:00:00Z',
    prefs: { enabled: true, time: '04:00', migrate_to_package: false },
  }
  assert.equal(updatePanelMode(status), 'migration-preference-error')
  assert.equal(updatesAvailable(status), false)
  assert.equal(updateActionAvailable(status), false)
  assert.equal(releaseSelection(status, selection, false), undefined)
  assert.equal(releaseSelection(status, oldRelease, false), undefined)
  assert.equal(canMigrateToPackage(status, selection), false)
  assert.equal(await saveMigrationChoice({ expected: false, selected: true }, status, async () => {
    assert.fail('must not save preferences while the marker error blocks updates')
  }), false)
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

test('a pending authorization cannot continue if a poll sees an unavailable or running updater', () => {
  const idle: UpdateStatus = { available: true, package_managed: true, prefs: { enabled: false, time: '04:00' } }
  assert.equal(updateActionAvailable(idle), true)
  assert.equal(updateActionAvailable({ ...idle, available: false }), false)
  assert.equal(updateActionAvailable({ ...idle, package_transaction_pending: true }), false)
  assert.equal(updateActionAvailable({ ...idle, job: { state: 'running', target: 'v0.4.0' } }), false)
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

test('updateLog fetches /api/updates/log with same-origin credentials', async (t) => {
  const payload: UpdateInstallerLog = { available: true, content: 'line 1\nline 2\n', truncated: true }
  const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json(payload))

  assert.deepEqual(await api.updateLog(), payload)
  assert.equal(fetch.mock.callCount(), 1)
  const [url, init] = fetch.mock.calls[0]!.arguments as unknown as [string, RequestInit]
  assert.equal(url, '/api/updates/log')
  assert.equal(init.method, 'GET')
  assert.equal(init.credentials, 'same-origin')
})

test('demo updateLog is unavailable before install and returns a synthetic log after install', async (t) => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => assert.fail('unexpected fetch'))
  assert.deepEqual(await demoAPI.updateLog(), { available: false, content: '' })

  const sim = createDemoUpdates()
  assert.deepEqual(sim.log(), { available: false, content: '' })
  const before = sim.status()
  assert.ok(before.previous)
  sim.install({ rollback: true, target: before.previous! })
  const during = sim.log()
  assert.equal(during.available, true)
  assert.ok(during.content.includes(before.previous!))
  assert.equal(fetch.mock.callCount(), 0)
})

test('migrationPrereqIssue classifies loading, probe failure, applicability, and blocking causes', () => {
  const base: EntwarePackageDiagnostics = {
    applicable: true,
    ready: false,
    can_install: true,
    opkg_available: true,
    packages: [
      { name: 'openssl-util', installed: false },
      { name: 'wget-ssl', installed: true },
      { name: 'ca-bundle', installed: true },
      { name: 'curl', installed: true },
      { name: 'flock', installed: true },
    ],
    config_issues: [],
    token_required: true,
  }

  assert.equal(migrationPrereqIssue(undefined, true, false), 'loading')
  assert.equal(migrationPrereqIssue(undefined, false, true), 'probe-failed')
  assert.equal(migrationPrereqIssue(undefined, false, false), null)
  assert.equal(migrationPrereqIssue({ ...base, applicable: false }, false, false), null)
  assert.equal(migrationPrereqIssue({ ...base, applicable: false }, true, false), null)
  assert.equal(migrationPrereqIssue({ ...base, applicable: false }, false, true), null)
  assert.equal(migrationPrereqIssue({ ...base, ready: true }, false, false), null)
  assert.equal(migrationPrereqIssue({ ...base, ready: true }, true, false), 'loading')
  assert.equal(migrationPrereqIssue({ ...base, ready: true }, false, true), 'probe-failed')
  assert.equal(migrationPrereqIssue({ ...base, opkg_available: false }, false, false), 'opkg-unavailable')
  assert.equal(migrationPrereqIssue({ ...base, config_unreadable: true }, false, false), 'config-issues')
  assert.equal(migrationPrereqIssue({ ...base, config_issues: ['no_check_certificate'] }, false, false), 'config-issues')
  assert.equal(migrationPrereqIssue(base, false, false), 'missing-packages')
  assert.equal(
    migrationPrereqIssue({ ...base, packages: base.packages.map((p) => ({ ...p, installed: true })) }, false, false),
    null,
  )
})

test('new update log, prereq, and flock locale keys stay in sync across en and ru', () => {
  assert.ok(en.entwarePackages.purposes.flock.length > 0)
  assert.ok(ru.entwarePackages.purposes.flock.length > 0)

  const newUpdateKeys = [
    'viewLog',
    'hideLog',
    'logRefresh',
    'logCopy',
    'logCopied',
    'logCopyFailed',
    'logLoading',
    'logError',
    'logRetry',
    'logEmpty',
    'logTruncated',
    'prereqsLoading',
    'prereqsProbeFailed',
    'prereqsMissing',
    'prereqsOpkgUnavailable',
    'prereqsConfigUnreadable',
    'prereqsConfigIssues',
    'installPrereqs',
    'retryPrereqs',
  ] as const

  for (const key of newUpdateKeys) {
    assert.equal(typeof en.updates[key], 'string', `en.updates.${key} must be a string`)
    assert.equal(typeof ru.updates[key], 'string', `ru.updates.${key} must be a string`)
    assert.ok(en.updates[key].length > 0, `en.updates.${key} must be non-empty`)
    assert.ok(ru.updates[key].length > 0, `ru.updates.${key} must be non-empty`)
  }
  assert.ok(en.updates.prereqsMissing.includes('{packages}'))
  assert.ok(ru.updates.prereqsMissing.includes('{packages}'))
  assert.ok(en.updates.prereqsConfigIssues.includes('{options}'))
  assert.ok(ru.updates.prereqsConfigIssues.includes('{options}'))
})
