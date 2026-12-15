import type { Config, RouterInterface } from './types.ts'

type LAN = Config['lan']
export type InterfaceRoleRequest = 'auto' | 'lan' | 'wan'

const forbiddenInterfaceChars = '!"\',/:#\\*?[]'

function validLiteralName(name: string, limit: number): boolean {
  if (!name || name.length > limit || name === '.' || name === '..' ||
      name.startsWith('-') || name.endsWith('+')) return false
  return [...name].every(ch => ch >= '!' && ch <= '~' && !forbiddenInterfaceChars.includes(ch))
}

// LAN rules use the primary Linux interface name, not an alternative name.
export function validInterfaceName(name: string): boolean {
  return validLiteralName(name, 15)
}

// WAN exclusions can match a Linux alternative name as well as a kernel name.
export function validWANName(name: string): boolean {
  return name !== 'lo' && validLiteralName(name, 127)
}

export function primaryIngress(lan: LAN): string {
  return lan.interface || 'br0' // model.Config.Defaults
}

export function requestedLANs(lan: LAN): string[] {
  return [primaryIngress(lan), ...(lan.additional_interfaces ?? [])]
}

export function requestedWANs(lan?: LAN): string[] {
  return [...(lan?.wan ? [lan.wan] : []), ...(lan?.additional_wans ?? [])]
}

export function sameInterfaceRoles(a: LAN, b: LAN): boolean {
  function sameNames(left: string[], right: string[]) {
    const names = new Set(left)
    return names.size === new Set(right).size && right.every(name => names.has(name))
  }
  return primaryIngress(a) === primaryIngress(b) &&
    sameNames(requestedLANs(a), requestedLANs(b)) && sameNames(requestedWANs(a), requestedWANs(b))
}

export function interfaceRoleRequest(lan: LAN, name: string): InterfaceRoleRequest {
  if (requestedLANs(lan).includes(name)) return 'lan'
  if (requestedWANs(lan).includes(name)) return 'wan'
  return 'auto'
}

// Subnet hints may omit numbered point-to-point links. Such an unselected
// link, like a missing name entered manually, can only be requested as pending.
export function lanRequestProblem(device?: RouterInterface): 'pending' | 'wan' | 'unverified' | undefined {
  if (device?.role === 'wan' || device?.discovery_warning) return 'wan'
  if (!device || device.missing) return 'pending'
  if (device.ingress !== 'unselected' && device.ingress !== 'active') return 'unverified'
  if (device.dns_vpn) return 'unverified'
  if (!device.ipv4_subnets?.length) return device.ingress === 'unselected' ? 'pending' : 'unverified'
}

// The selector can stage observed unselected links. Only typed entry can stage
// a missing name. Neither path bypasses the router's checks during Apply.
export function canRequestLAN(device: RouterInterface | undefined, allowMissing = false): boolean {
  const problem = lanRequestProblem(device)
  return !problem || (problem === 'pending' && (allowMissing || (!device?.missing && device?.ingress === 'unselected')))
}

// Changing one role never changes the primary LAN or promotes another WAN into
// the legacy slot. New WANs use the additional list, even if the slot is empty.
export function setInterfaceRole(lan: LAN, name: string, role: InterfaceRoleRequest, device?: RouterInterface, allowMissing = false): boolean {
  if (name === primaryIngress(lan) || (role === 'wan' && !validWANName(name)) ||
      (role === 'lan' && (!validInterfaceName(name) || name === 'lo' || primaryIngress(lan) === 'lo' || requestedWANs(lan).includes(name) ||
        !canRequestLAN(device, allowMissing)))) return false
  if (role === interfaceRoleRequest(lan, name)) return true
  const alreadyWAN = lan.wan === name
  const additionalLANs = (lan.additional_interfaces ?? []).filter(entry => entry !== name)
  const additionalWANs = (lan.additional_wans ?? []).filter(entry => entry !== name)
  if (role === 'lan') additionalLANs.push(name)
  if (role === 'wan' && !alreadyWAN) additionalWANs.push(name)
  if (role !== 'wan' && alreadyWAN) lan.wan = ''
  if (additionalLANs.length) lan.additional_interfaces = additionalLANs
  else delete lan.additional_interfaces
  if (additionalWANs.length) lan.additional_wans = additionalWANs
  else delete lan.additional_wans
  return true
}

// A primary change is explicit. Never choose a different link as a side effect
// of assigning WAN or Auto to another entry.
export function setPrimaryInterface(lan: LAN, name: string, device?: RouterInterface, allowMissing = false): boolean {
  if (!validInterfaceName(name) || name === 'lo' || requestedWANs(lan).includes(name) ||
      !canRequestLAN(device, allowMissing)) return false
  const additional = lan.additional_interfaces?.filter(entry => entry !== name)
  lan.interface = name
  if (additional?.length) lan.additional_interfaces = additional
  else delete lan.additional_interfaces
  return true
}
