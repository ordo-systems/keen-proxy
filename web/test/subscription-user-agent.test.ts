import assert from 'node:assert/strict'
import { test } from 'node:test'
import { normalizeSubscriptionUserAgent, subscriptionUserAgentPasteText } from '../src/domain/subscriptionUserAgent.ts'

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

test('subscription User-Agent accepts at most 512 UTF-8 bytes after ASCII spaces are trimmed', () => {
  const maxBytes = '\u00e9'.repeat(256)
  assert.equal(normalizeSubscriptionUserAgent(`  ${maxBytes}  `), maxBytes)
  assert.equal(normalizeSubscriptionUserAgent(`${maxBytes}a`), null)
  assert.equal(normalizeSubscriptionUserAgent(`${maxBytes}\u00a0`), null)
  assert.equal(normalizeSubscriptionUserAgent('a'.repeat(512)), 'a'.repeat(512))
  assert.equal(normalizeSubscriptionUserAgent('a'.repeat(513)), null)
})

test('subscription User-Agent paste preserves text and removes only one terminal line ending', () => {
  const value = '  Provider/1.2  '
  for (const ending of ['', '\n', '\r\n', '\r']) {
    assert.equal(subscriptionUserAgentPasteText(value + ending), value)
  }
  assert.equal(subscriptionUserAgentPasteText('\n'), '')
  for (const raw of ['A\nB', 'A\n\n', 'A\r\n\r\n', 'A\r\r\n', '\nA', 'A\n ', 'A\t', 'A\0B', 'A\x7f']) {
    assert.equal(subscriptionUserAgentPasteText(raw), null, JSON.stringify(raw))
  }
})

test('subscription User-Agent preserves non-ASCII separators in normal values and copied text', () => {
  for (const separator of ['\u0085', '\u2028', '\u2029']) {
    const value = `Provider${separator}/1.2`
    assert.equal(normalizeSubscriptionUserAgent(value), value)
    assert.equal(subscriptionUserAgentPasteText(value), value)
    assert.equal(subscriptionUserAgentPasteText(`${value}\r\n`), value)
  }
})
