import type { Client, Device } from '../types'

export const clientColumns = ['name', 'ip', 'mac', 'connection', 'online'] as const
export type ClientColumn = typeof clientColumns[number]
export type ClientOrder = '' | ClientColumn | `-${ClientColumn}`

export function clientOrder(value: string | null): ClientOrder {
  for (const column of clientColumns) {
    if (value === column) return column
    if (value === `-${column}`) return `-${column}`
  }
  return ''
}

// Sort only a network's display rows. Numeric collation compares IPv4 octets
// without treating a missing address as zero in either direction.
export function orderClients<T extends { mac: string, ip: string }>(
  rows: T[], order: ClientOrder, locale: string, name: (row: T) => string,
  connection: (row: T) => string, online: (row: T) => boolean,
) {
  if (!order) return rows
  const descending = order.startsWith('-')
  const column = descending ? order.slice(1) : order
  const collator = new Intl.Collator(locale, { numeric: column !== 'mac', sensitivity: 'base' })
  const value = (row: T) => {
    switch (column) {
      case 'name': return name(row)
      case 'connection': return connection(row)
      case 'online': return online(row) ? '1' : '0'
      case 'ip': return row.ip
      default: return row.mac
    }
  }
  return rows.map(row => ({ row, key: value(row) })).sort((a, b) => {
    if (column === 'ip' && !a.key !== !b.key) return a.key ? -1 : 1
    return collator.compare(a.key, b.key) * (descending ? -1 : 1) || a.row.mac.localeCompare(b.row.mac)
  }).map(item => item.row)
}

// Discovered labels are presentation hints; configured client names retain priority.
export function deviceDisplayName(client: Pick<Client, 'name'> | undefined, device: Device | undefined, ip: string, mac: string): string {
  return client?.name || device?.router_label || device?.hostname || ip || mac
}

// Search includes discovered names even when a manual name overrides their display.
export function deviceMatches(query: string, client: Pick<Client, 'name'> | undefined, device: Device | undefined, ip: string, mac: string): boolean {
  return [client?.name, device?.router_label, device?.hostname, ip, mac].some(value => value?.toLowerCase().includes(query.trim().toLowerCase()))
}
