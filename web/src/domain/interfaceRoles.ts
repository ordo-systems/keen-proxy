import type { Config, RouterInterface } from '../types.ts'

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
  const confirmations = Object.entries(a.confirmed_lans ?? {})
  return primaryIngress(a) === primaryIngress(b) &&
    sameNames(requestedLANs(a), requestedLANs(b)) && sameNames(requestedWANs(a), requestedWANs(b)) &&
    !!a.strict_ingress === !!b.strict_ingress &&
    confirmations.length === Object.keys(b.confirmed_lans ?? {}).length &&
    confirmations.every(([name, value]) => storedLANConfirmation(b, name) === value)
}

export function interfaceRoleRequest(lan: LAN, name: string): InterfaceRoleRequest {
  if (requestedLANs(lan).includes(name)) return 'lan'
  if (requestedWANs(lan).includes(name)) return 'wan'
  return 'auto'
}

export function validLANConfirmation(value: unknown): value is string {
  return typeof value === 'string' && /^[a-f\d]{64}$/.test(value)
}

export function storedLANConfirmation(lan: LAN | undefined, name: string): string | undefined {
  const confirmations = lan?.confirmed_lans
  return confirmations && Object.hasOwn(confirmations, name) ? confirmations[name] : undefined
}

// Only exact device evidence offered by the daemon can support the separate
// expert decision. It does not relax either ordinary role selector.
export function lanConfirmationCandidate(lan: LAN, name: string, device?: RouterInterface): string | undefined {
  const candidate = device?.lan_confirmation_candidate
  if (device?.name === name && !device.missing && !device.lan_confirmation_unavailable && name !== 'lo' && validInterfaceName(name) &&
      requestedLANs(lan).includes(name) && !requestedWANs(lan).includes(name) && validLANConfirmation(candidate)) return candidate
}

// Report whether the unchanged primary might rely on the kernel's legacy
// single-LAN exception. Absence of current evidence is not a clean bill of health.
export function legacyPrimaryRisk(applied: LAN | undefined, draft: LAN, device?: RouterInterface): 'reported' | 'notConfirmable' | 'unknown' | undefined {
  if (!applied || applied.strict_ingress || hasAdditionalInterfaceRoles(applied) ||
      Object.keys(applied.confirmed_lans ?? {}).length || primaryIngress(draft) !== primaryIngress(applied)) return
  const risk = primaryConfirmationRisk(draft, 'active', device)
  if (risk) return risk
  // Installed compatibility can cover routes that cannot be confirmed.
  // Discovery warnings do not say how the installed rules were admitted.
  if (device?.legacy_ingress_exception === true && device.ingress === 'active' &&
      !lanConfirmationCandidate(draft, primaryIngress(draft), device)) return 'notConfirmable'
}

// Removing the last additional role cannot switch off strict ingress.
export function strictPrimaryRemovalRisk(applied: LAN, draft: LAN, device?: RouterInterface): 'reported' | 'notConfirmable' | 'unknown' | undefined {
  if (!applied.strict_ingress || !hasAdditionalInterfaceRoles(applied) || hasAdditionalInterfaceRoles(draft) ||
      primaryIngress(draft) !== primaryIngress(applied)) return
  return primaryConfirmationRisk(draft, 'skipped', device)
}

function primaryConfirmationRisk(draft: LAN, state: 'active' | 'skipped', device?: RouterInterface): 'reported' | 'notConfirmable' | 'unknown' | undefined {
  const name = primaryIngress(draft)
  const candidate = lanConfirmationCandidate(draft, name, device)
  if (candidate && candidate === storedLANConfirmation(draft, name)) return
  if (device?.name !== name || device.lan_confirmation_unavailable || !device.ingress || device.ingress === 'unknown') return 'unknown'
  if (device.ingress !== state) return
  if (candidate) return 'reported'
  if (state === 'skipped') return 'notConfirmable'
}

export function hasAdditionalInterfaceRoles(lan: LAN): boolean {
  return !!(lan.additional_interfaces?.length || lan.additional_wans?.length)
}

// Bind consent to the evidence shown when the expert review was opened.
export function stageLANConfirmation(lan: LAN, name: string, reviewed: string, device?: RouterInterface): boolean {
  const candidate = lanConfirmationCandidate(lan, name, device)
  if (!candidate || candidate !== reviewed) return false
  lan.confirmed_lans = { ...lan.confirmed_lans, [name]: reviewed }
  return true
}

export function revokeLANConfirmation(lan: LAN, name: string): boolean {
  if (!lan.confirmed_lans || !Object.hasOwn(lan.confirmed_lans, name)) return false
  const next = { ...lan.confirmed_lans }
  delete next[name]
  if (Object.keys(next).length) lan.confirmed_lans = next
  else delete lan.confirmed_lans
  return true
}

// Subnet hints may omit numbered point-to-point links. Such an unselected
// link, like a missing name entered manually, can only be requested as pending.
export function lanRequestProblem(device?: RouterInterface): 'pending' | 'wan' | 'unverified' | undefined {
  if (device?.role === 'wan' || device?.discovery_warning) return 'wan'
  if (!device || device.missing) return 'pending'
  if (device.ingress !== 'unselected' && device.ingress !== 'active') return 'unverified'
  if (device.dns_vpn) return 'unverified'
  if (device.ingress === 'unselected' && !device.ipv4_subnets?.length) return 'pending'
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
  revokeLANConfirmation(lan, name)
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
  const previous = primaryIngress(lan)
  if (name !== previous) {
    revokeLANConfirmation(lan, previous)
    revokeLANConfirmation(lan, name)
  }
  const additional = lan.additional_interfaces?.filter(entry => entry !== name)
  lan.interface = name
  if (additional?.length) lan.additional_interfaces = additional
  else delete lan.additional_interfaces
  return true
}
