import { test } from 'node:test'
import assert from 'node:assert/strict'
import { hasProbeTime, healthState } from '../src/composables/health.ts'
const now = Date.parse('2026-11-06T12:00:00Z')
test('a running process without a probe is not a healthy VPN', () => {
  assert.equal(healthState(undefined, 15, now), 'unknown')
})
test('a failed HTTP probe is down even if it has a latency', () => {
  assert.equal(healthState({ok:false, checked:'2026-11-06T11:59:58Z', latency_ms:10},15,now),'down')
})
test('an expired successful probe cannot keep a green status', () => {
  assert.equal(healthState({ok:true, checked:'2026-11-06T11:57:00Z',latency_ms:20},15,now),'stale')
})
test('a fresh successful probe is up', () => {
  assert.equal(healthState({ok:true, checked:'2026-11-06T11:59:58Z',latency_ms:0},15,now),'up')
})
test('invalid probe time is unknown', () => {
  assert.equal(healthState({ok:true, checked:'bad',latency_ms:20},15,now),'unknown')
})
test('first-ever inconclusive probe is unknown, not stale or down', () => {
  assert.equal(
    healthState(
      {
        ok: false,
        unknown: true,
        checked: '0001-01-01T00:00:00Z',
        latency_ms: 0,
        probe_error: 'probe address probe.example did not resolve: SERVFAIL',
        probe_checked: '2026-11-06T11:59:58Z',
      },
      15,
      now,
    ),
    'unknown',
  )
})
test('post-success inconclusive probe is unknown, not currently up', () => {
  assert.equal(
    healthState(
      {
        ok: true,
        unknown: true,
        checked: '2026-11-06T11:59:58Z',
        latency_ms: 20,
        probe_error: 'probe address probe.example did not resolve: SERVFAIL',
        probe_checked: '2026-11-06T11:59:59Z',
      },
      15,
      now,
    ),
    'unknown',
  )
})
test('inconclusive probe takes precedence over stale confirmed timestamp', () => {
  assert.equal(
    healthState(
      {
        ok: false,
        unknown: true,
        checked: '2026-11-06T11:57:00Z',
        latency_ms: 0,
        probe_error: 'probe address probe.example did not resolve: timeout',
        probe_checked: '2026-11-06T11:59:59Z',
      },
      15,
      now,
    ),
    'unknown',
  )
})
test('hasProbeTime rejects empty, invalid, and Go zero timestamps', () => {
  assert.equal(hasProbeTime(undefined), false)
  assert.equal(hasProbeTime(''), false)
  assert.equal(hasProbeTime('0001-01-01T00:00:00Z'), false)
  assert.equal(hasProbeTime('bad'), false)
  assert.equal(hasProbeTime('2026-11-06T11:59:58Z'), true)
})

test('a successful result expires even when no new status arrives', async (t) => {
  const { effectScope } = await import('vue')
  const { useHealthState } = await import('../src/composables/health.ts')
  t.mock.timers.enable({ apis: ['Date', 'setInterval'], now })
  const scope = effectScope()
  try {
    const state = scope.run(() => useHealthState(() => ({ok:true, checked:'2026-11-06T12:00:00Z', latency_ms:20}), () => 15))!
    assert.equal(state.value, 'up')
    t.mock.timers.tick(120_000)
    assert.equal(state.value, 'stale')
  } finally {
    scope.stop()
    t.mock.timers.reset()
  }
})
