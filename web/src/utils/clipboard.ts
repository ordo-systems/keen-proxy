// Copy text via the Clipboard API, falling back to an off-screen textarea and
// execCommand('copy') for router panels served over plain HTTP.
export async function copyToClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      // Fall through to legacy copy when Clipboard API is blocked or unavailable.
    }
  }

  if (typeof document === 'undefined' || !document.body) return false

  const active = document.activeElement as HTMLElement | null
  const textarea = document.createElement('textarea')
  textarea.value = text
  textarea.setAttribute('readonly', '')
  textarea.style.position = 'fixed'
  textarea.style.top = '0'
  textarea.style.left = '0'
  textarea.style.opacity = '0'
  textarea.style.pointerEvents = 'none'
  document.body.appendChild(textarea)
  try {
    textarea.select()
    textarea.setSelectionRange?.(0, text.length)
    return typeof document.execCommand === 'function' && document.execCommand('copy') === true
  } catch {
    return false
  } finally {
    document.body.removeChild(textarea)
    if (active && active !== textarea && active.isConnected !== false && typeof active.focus === 'function') {
      active.focus({ preventScroll: true })
    }
  }
}
