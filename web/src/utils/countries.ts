// Country helpers using Intl region display names.

// Flag emoji and country labels use two ASCII letters.
export function isCountryCode(cc: unknown): cc is string {
  return typeof cc === 'string' && /^[A-Za-z]{2}$/.test(cc)
}

// Convert a two-letter country code to regional indicator emoji.
export function flag(cc?: string): string {
  if (!isCountryCode(cc)) return ''
  const up = cc.toUpperCase()
  return String.fromCodePoint(0x1f1e6 + up.charCodeAt(0) - 65, 0x1f1e6 + up.charCodeAt(1) - 65)
}

export function createRegionNames(lang: string): Intl.DisplayNames | null {
  try {
    return new Intl.DisplayNames([lang], { type: 'region', fallback: 'none' })
  } catch {
    return null
  }
}

// Localize a country code, keeping the uppercase label when Intl has no name.
export function formatCountryName(cc: string, names: Intl.DisplayNames | null): string {
  const up = cc.toUpperCase()
  return (isCountryCode(cc) ? names?.of(up) : undefined) ?? up
}

// Enumerate two-letter region codes recognized by Intl.DisplayNames.
export function listCountries(
  lang: string,
  names: Intl.DisplayNames | null = createRegionNames(lang),
): { code: string; name: string }[] {
  const out: { code: string; name: string }[] = []
  for (let a = 65; a <= 90; a++) {
    for (let b = 65; b <= 90; b++) {
      const code = String.fromCharCode(a, b)
      const name = names?.of(code)
      if (name && name !== code && !/^(EU|EZ|UN|ZZ|QO|XA|XB)$/.test(code)) out.push({ code, name })
    }
  }
  return out.sort((x, y) => x.name.localeCompare(y.name, lang))
}
