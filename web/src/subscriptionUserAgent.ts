// Match the backend's header validation before trimming ASCII spaces.
// An empty result means the default; null means the value cannot be sent.
export function normalizeSubscriptionUserAgent(value: string): string | null {
  if (/[\x00-\x1f\x7f]/.test(value)) return null
  return value.replace(/^ +| +$/g, '')
}
