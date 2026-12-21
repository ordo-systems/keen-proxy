import assert from 'node:assert/strict'
import { test } from 'node:test'
import { api } from '../src/api.ts'
import { api as demoAPI } from '../src/demo/api.ts'
import {
  canSubmitEntwareInstall,
  entwareInstallOutcome,
  missingEntwarePackages,
  nextConfirmedApplicable,
  shouldShowEntwarePackagesPanel,
} from '../src/domain/entwarePackages.ts'
import type { EntwarePackageDiagnostics } from '../src/types'

test('fetches Entware package prerequisites with same-origin credentials', async (t) => {
  const status = {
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
  const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json(status))

  assert.deepEqual(await api.entwarePackages(), status)
  assert.equal(fetch.mock.callCount(), 1)
  const [url, init] = fetch.mock.calls[0]!.arguments as unknown as [string, RequestInit]
  assert.equal(url, '/api/diagnostics/entware-packages')
  assert.equal(init.method, 'GET')
  assert.equal(init.credentials, 'same-origin')
  assert.equal(new Headers(init.headers).get('Authorization'), null)
})

test('installs Entware prerequisites with a one-shot bearer token without cookies', async (t) => {
  const after = {
    applicable: true,
    ready: true,
    can_install: false,
    opkg_available: true,
    packages: [
      { name: 'openssl-util', installed: true },
      { name: 'wget-ssl', installed: true },
      { name: 'ca-bundle', installed: true },
      { name: 'curl', installed: true },
      { name: 'flock', installed: true },
    ],
    config_issues: [],
    token_required: true,
  }
  const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json(after))

  assert.deepEqual(await api.installEntwarePackages('fixture-token'), after)
  assert.equal(fetch.mock.callCount(), 1)
  const [url, init] = fetch.mock.calls[0]!.arguments as unknown as [string, RequestInit]
  assert.equal(url, '/api/diagnostics/entware-packages/install')
  assert.equal(init.method, 'POST')
  assert.equal(init.credentials, 'omit')
  assert.equal(init.redirect, 'error')
  assert.equal(new Headers(init.headers).get('Authorization'), 'Bearer fixture-token')
})

test('installs Entware prerequisites using same-origin session when no one-shot token is passed', async (t) => {
  const after = {
    applicable: true,
    ready: true,
    can_install: false,
    opkg_available: true,
    packages: [],
    config_issues: [],
    token_required: false,
  }
  const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json(after))

  assert.deepEqual(await api.installEntwarePackages(), after)
  assert.equal(fetch.mock.callCount(), 1)
  const [url, init] = fetch.mock.calls[0]!.arguments as unknown as [string, RequestInit]
  assert.equal(url, '/api/diagnostics/entware-packages/install')
  assert.equal(init.method, 'POST')
  assert.equal(init.credentials, 'same-origin')
  assert.equal(new Headers(init.headers).get('Authorization'), null)
})

test('static demo reports non-applicable Entware prerequisites and rejects installation', async (t) => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => assert.fail('unexpected fetch'))
  const unsupported = {
    applicable: false,
    ready: false,
    can_install: false,
    opkg_available: false,
    packages: [],
    config_issues: [],
    token_required: true,
  }

  assert.deepEqual(await demoAPI.entwarePackages(), unsupported)
  await assert.rejects(demoAPI.installEntwarePackages('fixture-token'), /router/)
  assert.equal(fetch.mock.callCount(), 0)
})

test('panel stays hidden on initial probe failure and stays visible on subsequent refresh failure', () => {
  let confirmed = false
  // Initial failure (undefined status) does not confirm applicability.
  confirmed = nextConfirmedApplicable(confirmed, undefined)
  assert.equal(shouldShowEntwarePackagesPanel(confirmed), false)

  // Non-applicable host stays hidden.
  confirmed = nextConfirmedApplicable(confirmed, {
    applicable: false,
    ready: false,
    can_install: false,
    opkg_available: false,
    packages: [],
    config_issues: [],
    token_required: false,
  })
  assert.equal(shouldShowEntwarePackagesPanel(confirmed), false)

  // Applicable Entware host confirms panel visibility.
  confirmed = nextConfirmedApplicable(confirmed, {
    applicable: true,
    ready: false,
    can_install: true,
    opkg_available: true,
    packages: [{ name: 'openssl-util', installed: false }],
    config_issues: [],
    token_required: true,
  })
  assert.equal(shouldShowEntwarePackagesPanel(confirmed), true)

  // Later refresh failure keeps the panel visible so the retry error alert renders.
  confirmed = nextConfirmedApplicable(confirmed, undefined)
  assert.equal(shouldShowEntwarePackagesPanel(confirmed), true)
})

test('config_unreadable blocks installation and outcome reflects ready vs unverified', () => {
  const base: EntwarePackageDiagnostics = {
    applicable: true,
    ready: false,
    can_install: true,
    opkg_available: true,
    packages: [
      { name: 'openssl-util', installed: false },
      { name: 'curl', installed: true },
    ],
    config_issues: [],
    token_required: true,
  }

  assert.deepEqual(missingEntwarePackages(base).map((p) => p.name), ['openssl-util'])
  assert.equal(canSubmitEntwareInstall({ open: true, status: base, refreshing: false, loading: false, token: '' }), false)
  assert.equal(canSubmitEntwareInstall({ open: true, status: base, refreshing: false, loading: false, token: 'secret' }), true)
  assert.equal(
    canSubmitEntwareInstall({
      open: true,
      status: { ...base, config_unreadable: true },
      refreshing: false,
      loading: false,
      token: 'secret',
    }),
    false,
  )
  assert.equal(
    canSubmitEntwareInstall({
      open: true,
      status: { ...base, config_issues: ['no_check_certificate'] },
      refreshing: false,
      loading: false,
      token: 'secret',
    }),
    false,
  )

  assert.equal(entwareInstallOutcome({ ...base, ready: false }), 'unverified')
  assert.equal(entwareInstallOutcome({ ...base, ready: true, can_install: false }), 'ready')
})
