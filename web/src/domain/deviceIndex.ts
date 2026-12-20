import { normalizeMAC } from '../utils/mac.ts'
import type { Device } from '../types'

// A record with online:false is synthesized for a configured MAC without a
// neighbor entry. It still carries the applied policy, but it is not a
// discovery result: addresses and conflicts from it must not enter discovery.
export function deviceOnline(device: Device | undefined): boolean {
  return !!device && device.online !== false
}

export function deviceIndex(devices: readonly Device[]): Map<string, Device> {
  return new Map(devices.map(device => [normalizeMAC(device.mac), device]))
}

export function observedDevices(devices: readonly Device[]): Device[] {
  return devices.filter(device => deviceOnline(device))
}
