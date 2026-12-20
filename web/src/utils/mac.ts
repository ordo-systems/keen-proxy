// The daemon accepts every form net.ParseMAC does and returns net.HardwareAddr.String():
// lowercase bytes joined by colons. Keep map keys and comparisons in that
// canonical form so configured hyphen or dotted MACs join discovered rows.
const BYTE = /^[0-9a-f]{2}$/i

function separated(value: string, separatorIndex: number, bytesPerGroup: number, groups: number): string | undefined {
  const separator = value[separatorIndex]
  if (separator !== ':' && separator !== '-' && separator !== '.') return undefined
  const bytes: string[] = []
  let index = 0
  for (let group = 0; group < groups; group++) {
    for (let byte = 0; byte < bytesPerGroup; byte++) {
      const pair = value.slice(index, index + 2)
      if (!BYTE.test(pair)) return undefined
      bytes.push(pair)
      index += 2
    }
    if (group < groups - 1) {
      if (value[index] !== separator) return undefined
      index++
    }
  }
  return index === value.length ? bytes.join(':').toLowerCase() : undefined
}

// Invalid input keeps its lowercased spelling so two different drafts do not
// collapse into one row while the operator is still typing.
export function normalizeMAC(value: string): string {
  if (value.length >= 14) {
    if (value[2] === ':' || value[2] === '-') {
      const groups = (value.length + 1) / 3
      if (Number.isInteger(groups) && (groups === 6 || groups === 8 || groups === 20)) {
        return separated(value, 2, 1, groups) ?? value.toLowerCase()
      }
    } else if (value[4] === '.') {
      const groups = (value.length + 1) / 5
      if (Number.isInteger(groups) && (groups === 3 || groups === 4 || groups === 10)) {
        return separated(value, 4, 2, groups) ?? value.toLowerCase()
      }
    }
  }
  return value.toLowerCase()
}
