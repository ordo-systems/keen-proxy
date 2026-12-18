import assert from 'node:assert/strict'
import { test } from 'node:test'
import { normalizeSubscriptionUserAgent } from '../src/subscriptionUserAgent.ts'

test('subscription User-Agent keeps internal and non-ASCII spaces, trimming only outer ASCII spaces', () => {
  assert.equal(normalizeSubscriptionUserAgent('  Provider/1.2  (router)  '), 'Provider/1.2  (router)')
  assert.equal(normalizeSubscriptionUserAgent(' \u00a0Provider/1.2\u00a0 '), '\u00a0Provider/1.2\u00a0')
  assert.equal(normalizeSubscriptionUserAgent('   '), '')
  assert.equal(normalizeSubscriptionUserAgent(''), '')
})

test('subscription User-Agent rejects every ASCII control even when surrounded by spaces', () => {
  for (const code of [...Array.from({ length: 32 }, (_, i) => i), 127]) {
    const character = String.fromCharCode(code)
    assert.equal(normalizeSubscriptionUserAgent(` ${character} `), null, `character ${code}`)
    assert.equal(normalizeSubscriptionUserAgent(`Provider${character}/1.2`), null, `character ${code}`)
  }
})
