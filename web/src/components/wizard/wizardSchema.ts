import type { Connection } from '../../types'
import type { ManualFields } from '../../domain/connectionDraft'

// Field metadata controls localized labels and concealed credential inputs.
export interface FormField {
  key: string
  label: string
  secret?: boolean
}

export interface WizardMethodOption {
  value: string
  label: string
}

type Translate = (key: string) => string

const PROTOCOL_LABELS: Record<string, string> = {
  wireguard: 'WireGuard',
  amneziawg: 'AmneziaWG',
  vless: 'VLESS',
  shadowsocks: 'Shadowsocks',
  trojan: 'Trojan',
  hysteria2: 'Hysteria2',
  socks: 'SOCKS',
  raw: 'sing-box',
}

export function createInitialFields(): ManualFields {
  return {
    id: '',
    name: '',
    protocol: 'vless',
    server: '',
    port: '443',
    uuid: '',
    security: 'reality',
    sni: '',
    publicKey: '',
    shortId: '',
    flow: 'xtls-rprx-vision',
    fingerprint: 'chrome',
    password: '',
    cipher: 'aes-128-gcm',
    username: '',
    version: '5',
    privateKey: '',
    address: '',
    peerKey: '',
    endpoint: '',
    psk: '',
    mtu: '',
    keepalive: '',
    amneziawg: '',
  }
}

export function wizardProtocolName(protocol: string, t: Translate): string {
  if (protocol === 'router-interface') return t('ui.routerVPN')
  return PROTOCOL_LABELS[protocol] ?? ''
}

export function wizardMethods(protocol: string, t: Translate): WizardMethodOption[] {
  if (protocol === 'router-interface') return []
  if (protocol === 'raw') {
    return [
      { value: 'file', label: t('ui.byFile') },
      { value: 'json', label: 'JSON' },
    ]
  }
  if (protocol === 'amneziawg') {
    return [
      { value: 'file', label: t('ui.byFile') },
      { value: 'manual', label: t('ui.awgPaste') },
    ]
  }
  if (protocol === 'wireguard') {
    return [
      { value: 'conf', label: t('ui.pasteConf') },
      { value: 'file', label: t('ui.byFile') },
      { value: 'manual', label: t('ui.manual') },
    ]
  }
  return [
    { value: 'link', label: t('ui.byLink') },
    { value: 'file', label: t('ui.byFile') },
    { value: 'manual', label: t('ui.manual') },
  ]
}

export function wizardInputFields(protocol: string, method: string, t: Translate): FormField[] {
  const common: FormField[] = [
    { key: 'name', label: t('dialog.name') },
    { key: 'id', label: t('dialog.id') },
  ]
  if (protocol === 'router-interface') return common.slice(0, 1)
  if (method !== 'manual') return common
  if (protocol === 'amneziawg') return common
  if (protocol === 'wireguard') {
    return [
      ...common,
      { key: 'privateKey', label: t('ui.privateKey'), secret: true },
      { key: 'address', label: t('ui.address') },
      { key: 'endpoint', label: t('ui.endpoint') },
      { key: 'peerKey', label: t('ui.peerKey') },
    ]
  }
  const main: FormField[] = [
    ...common,
    { key: 'server', label: t('ui.server') },
    { key: 'port', label: t('ui.port') },
  ]
  if (protocol === 'vless') {
    main.push({ key: 'uuid', label: 'UUID', secret: true })
  }
  if (['trojan', 'hysteria2', 'shadowsocks'].includes(protocol)) {
    main.push({ key: 'password', label: t('ui.password'), secret: true })
  }
  if (protocol === 'socks') {
    main.push(
      { key: 'username', label: t('ui.username') },
      { key: 'password', label: t('ui.password'), secret: true },
    )
  }
  return main
}

export function protocolHasTLS(protocol: string, method: string): boolean {
  return method === 'manual' && ['vless', 'trojan', 'hysteria2'].includes(protocol)
}

export function wizardAdvancedFields(protocol: string): FormField[] {
  if (protocol === 'wireguard') {
    return [
      { key: 'psk', label: 'Preshared key', secret: true },
      { key: 'mtu', label: 'MTU' },
      { key: 'keepalive', label: 'Keepalive' },
    ]
  }
  if (protocol === 'vless') {
    return [
      { key: 'flow', label: 'Flow' },
      { key: 'fingerprint', label: 'Fingerprint' },
    ]
  }
  return []
}

// Enforce slug syntax and reject reserved or duplicate connection identifiers.
export function validateConnectionIdentity(candidate: Connection, existing: Connection[]) {
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(candidate.id)) throw new Error('id')
  if (
    ['direct', 'block'].includes(candidate.id) ||
    existing.some((item) => item.id === candidate.id)
  ) {
    throw new Error('duplicate')
  }
}
