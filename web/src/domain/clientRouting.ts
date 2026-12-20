import { inNet } from './lanDiscovery.ts'
import { hasDirectSource } from './directSources.ts'
import type { Client, Device, Mode, Network } from '../types'

export type RoutingMode = 'split' | 'full'
type Policy = { mode: RoutingMode | 'off'; target?: string }

// Like the compiler, use the first configured prefix, even if it is off.
export function policyNetwork(networks: readonly Network[], ip: string): Network | undefined {
  if (!ip || ip.includes(':')) return
  return networks.find(network => inNet(ip, network.cidr))
}

export interface ClientRoutingPolicy {
  mode: RoutingMode | 'off'
  target?: string
  // "ndms" is a projected Split/Off policy for a discovered device whose row
  // carries no explicit mode or target. Any manual routing override wins.
  source: 'none' | 'network' | 'mixed' | 'own' | 'ndms'
  editableTarget?: string
}

export interface ClientRoutingStatus {
  // Stored policy, including an override that may be inactive.
  saved: ClientRoutingPolicy
  // Policy the compiler actually applies.
  effective: ClientRoutingPolicy
  suppressed: boolean
}

// Only an explicit mode or target is a manual routing override. A name and a
// pinned address are identity: they survive a reset and never suppress NDMS.
export function clientOverridesPolicy(client: Client | undefined): boolean {
  return !!client && !!(client.mode || client.target)
}

// NDMS projects only Split and Off for MACs without an explicit routing
// override. The daemon already applies the same MAC/IP binding caveats as the
// compiler, so a row that only names or pins the device keeps the overlay.
function ndmsRoutingMode(client: Client | undefined, device: Device | undefined): Mode | undefined {
  if (device?.routing_source !== 'ndms' || clientOverridesPolicy(client)) return
  const mode = device.mode
  return mode === 'split' || mode === 'full' || mode === 'off' ? mode : undefined
}

export function clientRouting(client?: Client, network?: Network, device?: Device): ClientRoutingPolicy {
  const ndmsMode = ndmsRoutingMode(client, device)
  const configuredMode = client?.mode || ndmsMode || network?.mode
  const mode: ClientRoutingPolicy['mode'] = configuredMode ? configuredMode : 'off'
  const target = client?.target || network?.target || (mode === 'full' ? 'direct' : undefined)
  const source = client?.mode ? 'own' : ndmsMode ? 'ndms' : !network ? 'none' : client?.target ? 'mixed' : 'network'
  // An off network's target may just be a fallback for other clients.
  const editableTarget = mode === 'off' ? client?.target : target
  return { mode, target, source, editableTarget }
}

// The compiler ignores a learned positive client policy when different MACs
// claim one IPv4 or one MAC has several IPv4 addresses in multi-LAN mode.
// Static IP policies and Off stay active.
export function clientRoutingView(
  client: Client | undefined,
  network: Network | undefined,
  addressConflict = false,
  bindingUnresolved = false,
  device?: Device,
): ClientRoutingStatus {
  // A suppressed explicit override falls back to the network policy only: the
  // compiler does not apply the NDMS overlay to a MAC with an explicit row.
  const saved = clientRouting(client, network, device)
  const suppressed = (addressConflict || bindingUnresolved) && !client?.ip && clientOverridesPolicy(client) &&
    (saved.mode === 'full' || saved.mode === 'split')
  return { saved, effective: suppressed ? clientRouting(undefined, network) : saved, suppressed }
}

// Choosing a connection overrides only the target. The client keeps its own
// mode or continues inheriting the network mode.
export function clientTargetOverride(target: string | undefined, knownTarget: (target?: string) => string | undefined): Pick<Client, 'target'> | undefined {
  const known = knownTarget(target)
  return known ? { target: known } : undefined
}

// Reset needs somewhere for the device to go: its network, an inactive override
// whose fallback is already shown, or a selected NDMS policy that applies even
// outside every configured subnet. A network-inheriting or NDMS-sourced row has
// no override of its own to clear, so its identity is never dropped here.
export function canResetClientOverride(client: Client | undefined, network: Network | undefined, suppressed: boolean, ndms = false): boolean {
  return clientOverridesPolicy(client) && (!!network || suppressed || ndms)
}

// Reset clears saved policy fields or removes a row created only by the routing
// editor. A name or pinned address is identity: it is kept, and the device then
// follows its NDMS policy or its network settings.
export function resetClientOverride(clients: Client[], client: Client | undefined, editorOnly: boolean) {
  if (!client || !clientOverridesPolicy(client)) return
  const index = clients.indexOf(client)
  const hasSource = hasDirectSource(client)
  if (editorOnly && !hasSource) {
    if (index >= 0) clients.splice(index, 1)
    return
  }
  delete client.mode
  delete client.target
  if (!client.name && !client.ip && !hasSource && index >= 0) clients.splice(index, 1)
}

export function selectedRouting({ mode, target }: Policy): RoutingMode {
  // While off, a stored target is the only representation of a planned full policy.
  return mode === 'full' || (mode === 'off' && target) ? 'full' : 'split'
}

// The connection column shows a planned full tunnel even while participation is off.
export function displayedClientTarget(policy: ClientRoutingPolicy) {
  const { mode, editableTarget } = policy
  return selectedRouting({ mode, target: editableTarget }) === 'full' ? editableTarget : undefined
}

export function routingPolicy(mode: RoutingMode, on: boolean, target?: string): Policy | undefined {
  if (mode === 'full' && (!target || target === 'block')) return
  return { mode: on ? mode : 'off', target: mode === 'full' ? target : undefined }
}

export function participationPolicy(policy: Policy, on: boolean, knownTarget: (target?: string) => string | undefined): Policy | undefined {
  if (selectedRouting(policy) === 'split') return routingPolicy('split', on)
  const target = policy.target || 'direct' // A saved full client without a target routes directly.
  if (!on) return { mode: 'off', target }
  return routingPolicy('full', true, knownTarget(target))
}

export function networkRoutingMode(network?: Network, remembered?: RoutingMode): RoutingMode {
  return network?.mode === 'full' || network?.mode === 'split' ? network.mode : remembered ?? 'split'
}

export function networkRoutingPolicy(network: Network | undefined, mode: RoutingMode, on: boolean, target?: string): Policy | undefined {
  const next = routingPolicy(mode, on, target)
  if (!next) return
  // The compiler reads the network target as a client fallback even in split/off mode.
  return { mode: next.mode, target: mode === 'split' ? network?.target : target }
}

// This path writes a policy only. It is never allowed to infer or edit ingress.
export function setManualNetworkMode(networks: Network[], network: Network | undefined, mode: Policy['mode'], detected?: Pick<Network, 'name' | 'cidr'>) {
  if (network) network.mode = mode
  else if (detected && mode === 'split') networks.push({ ...detected, mode })
}

export function networkParticipationMode(network: Network | undefined, remembered: RoutingMode | undefined, knownTarget: (target?: string) => string | undefined): RoutingMode | undefined {
  const target = network?.target
  if (target && !knownTarget(target)) return
  const mode = networkRoutingMode(network, remembered)
  if (mode === 'full' && !target) return
  return mode
}
