export const subscriptionUserAgentMaxBytes = 512
const asciiControls = /[\x00-\x1f\x7f]/
const encoder = new TextEncoder()

// Validate the configured header, not its clipboard representation. An empty value means the default.
export function parseSubscriptionUserAgent(raw: string): { value: string; error?: never } | { value: null; error: 'controls' | 'length' } {
  if (asciiControls.test(raw)) return { value: null, error: 'controls' }
  const value = raw.replace(/^ +| +$/g, '')
  if (encoder.encode(value).length > subscriptionUserAgentMaxBytes) return { value: null, error: 'length' }
  return { value }
}

export function normalizeSubscriptionUserAgent(value: string): string | null {
  return parseSubscriptionUserAgent(value).value
}

// Allow one copied line ending without losing interior line breaks to the browser's input sanitization.
export function subscriptionUserAgentPasteText(text: string): string | null {
  const line = text.replace(/(?:\r\n|[\r\n])$/, '')
  return asciiControls.test(line) ? null : line
}
