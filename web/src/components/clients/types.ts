import type { Client, Device, Network } from '../../types'
import type { ClientRoutingPolicy, RoutingMode } from '../../domain/clientRouting'
import type { ClientColumn } from '../../domain/deviceNames'
import type { discoveredLANs, discoveredLANState } from '../../domain/lanDiscovery'

export type NetworkMode = 'off' | RoutingMode

export type DiscoveredSubnet = ReturnType<typeof discoveredLANs>[number]

export type DetectedLAN = ReturnType<typeof discoveredLANState> & {
  subnet: DiscoveredSubnet
  key: string
  label: string
}

// Combines a configured client with its discovered address and online state.
export interface ClientRowData {
  key: string
  client?: Client
  device?: Device
  ip: string
  mac: string
}

export type ClientPolicyRow = ClientRowData & {
  network?: Network
  detectedLAN: boolean
  policy: ClientRoutingPolicy
  effective: ClientRoutingPolicy
  suppressed: boolean
  bindingUnresolved: boolean
}

export interface ClientSection {
  net?: Network
  detected?: DetectedLAN
  key: string
  renderKey: string
  invalidCIDR: boolean
  rows: ClientPolicyRow[]
  total: number
  inherited: number
}

export interface ConnectionChoice {
  value: string
  label: string
}

export type ColumnTitles = Record<ClientColumn, string>
