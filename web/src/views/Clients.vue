<script lang="ts">
import { reactive } from 'vue'
import type { Network } from '../types'
import type { RoutingMode } from '../domain/clientRouting'

// Keep a network's next mode for this draft, without overloading its fallback target.
const rememberedNetworkModes = reactive(new WeakMap<Network, RoutingMode>())
</script>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, toRaw, watch } from 'vue'
import { NButton, NInput, NSwitch, NTooltip, useDialog, useMessage } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { Users, Plus, Trash2, RefreshCw, ChevronDown, ChevronRight, Network as NetIcon, Search, UserPlus } from '@lucide/vue'
import {
  store, selectableConnections, selectableSubscriptions, targetLabel, isEditorOnlyClient, markConfiguredClient, markEditorOnlyClient,
} from '../composables/store'
import type { Client, Device, DirectSourceAddress, Mode, NdmsPolicyStatus, RouterInterface } from '../types'
import { clientColumns, clientOrder, deviceDisplayName, deviceMatches, orderClients, type ClientColumn, type ClientOrder } from '../domain/deviceNames'
import { deviceIndex, deviceOnline, observedDevices } from '../domain/deviceIndex'
import { normalizeMAC } from '../utils/mac.ts'
import { api } from '../api'
import { discoveredLANs, discoveredLANState, inNet, isLANClientIP, isLANNetworkCIDR, setDiscoveredLANMode } from '../domain/lanDiscovery'
import { routerInterfaceName } from '../domain/routerInterface'
import { ndmsRoutingProfiles } from '../domain/ndmsPolicy'
import { hasDirectSource, type DirectSourceKey } from '../domain/directSources'
import {
  canResetClientOverride, clientOverridesPolicy, clientRoutingView, clientTargetOverride, displayedClientTarget, networkParticipationMode, networkRoutingMode,
  networkRoutingPolicy, participationPolicy, policyNetwork, resetClientOverride, routingPolicy,
  selectedRouting, setManualNetworkMode, type ClientRoutingPolicy,
} from '../domain/clientRouting'
import VPNNetworkHints from '../components/VPNNetworkHints.vue'
import NdmsPolicyPanel from '../components/NdmsPolicyPanel.vue'
import DirectSourceFields from '../components/DirectSourceFields.vue'

const dialog = useDialog()
const message = useMessage()
const { t, locale } = useI18n()
const orderKey = 'keenproxy-client-order'
const order = ref<ClientOrder>('')
try { order.value = clientOrder(localStorage.getItem(orderKey)) } catch { /* Storage is optional. */ }
watch(order, value => {
  try { localStorage.setItem(orderKey, value) } catch { /* Retain the session preference. */ }
})
const titles = computed(() => ({
  name: t('clients.thName'), ip: t('clients.thIP'), mac: t('clients.thMAC'),
  connection: t('groups.colTarget'), online: t('clients.online'),
}))
function cycle(column: ClientColumn) {
  order.value = order.value === column ? `-${column}` : order.value === `-${column}` ? '' : column
}
const editing = ref<{
  key: string
  section: string
  net?: Network
  renderKey: string
  sectionOrder: Map<Network | string, number>
  rowOrder: Map<string, number>
  row: HTMLElement
}>()
const clientTable = ref<HTMLElement>()
let focusObserver: MutationObserver | undefined

function startEdit(event: FocusEvent, key: string, section: Section) {
  const row = event.currentTarget as HTMLElement
  if (editing.value?.row === row) return
  editing.value = {
    key, section: section.key, net: section.net, renderKey: section.renderKey, row,
    sectionOrder: new Map(sections.value.map((sec, i) => [sec.net ?? sec.key, i])),
    rowOrder: new Map(section.rows.map((r, i) => [r.key, i])),
  }
}

function finishEdit(event: FocusEvent) {
  const row = editing.value?.row
  if (row === event.currentTarget && !row.contains(event.relatedTarget as Node | null)) editing.value = undefined
}
const cfg = computed(() => store.state.config!)
const hasNdmsProfiles = computed(() => ndmsRoutingProfiles(cfg.value).length > 0)
const q = ref('')
const closed = ref<Record<string, boolean>>({})
// Full-mode tunnels include subscriptions: a subscription-only configuration
// must not fall through to Direct when a device or network enables full mode.
const tunnelChoices = computed(() => [...selectableConnections(), ...selectableSubscriptions()])
const firstConnection = computed(() => tunnelChoices.value[0]?.value)
const tunnelIDs = computed(() => new Set([
  ...cfg.value.connections!.map(c => c.id),
  ...(cfg.value.subscriptions ?? []).map(s => s.id),
]))
const manualLANEdits = reactive(new Set<string>())
const openSources = ref<string>()
const sourceAddresses = ref<DirectSourceAddress[]>()
const sourcesLoading = ref(false)
const sourcesFailed = ref(false)

async function loadDirectSources() {
  if (sourcesLoading.value) return
  sourcesLoading.value = true
  sourcesFailed.value = false
  try {
    sourceAddresses.value = await api.directSources()
  } catch {
    sourceAddresses.value = undefined
    sourcesFailed.value = true
  } finally {
    sourcesLoading.value = false
  }
}

function toggleDirectSources(key: string) {
  openSources.value = openSources.value === key ? undefined : key
  if (openSources.value && !sourceAddresses.value) void loadDirectSources()
}

function sourcePanelID(key: string) {
  return `direct-source-${key}`
}

function setNetworkSource(network: Network, key: DirectSourceKey, value: string) {
  if (value) network[key] = value
  else delete network[key]
}

function knownTarget(target?: string): string | undefined {
  return target && target !== 'block' && (target === 'direct' || tunnelIDs.value.has(target)) ? target : undefined
}

function connectionChoices(current?: string) {
  const choices = [...selectableConnections(current), ...selectableSubscriptions(current)]
  if (current && !choices.some(choice => choice.value === current)) {
    choices.unshift({ value: current, label: targetLabel(current) })
  }
  return choices
}

const inventory = ref<RouterInterface[]>([])
const inventoryLoading = ref(false)
const inventoryFailed = ref(false)
const discoveredSubnets = computed(() => discoveredLANs(inventory.value))
const inventoryReady = computed(() => !inventoryLoading.value && discoveredSubnets.value.length > 0)
const manualOverride = ref(false)
const canEditManually = computed(() => inventoryReady.value || manualOverride.value)
async function loadInventory() {
  if (inventoryLoading.value) return
  inventoryLoading.value = true
  inventoryFailed.value = false
  manualOverride.value = false
  try {
    inventory.value = await store.readInterfaceInventory()
  } catch {
    inventory.value = []
    inventoryFailed.value = true
  } finally {
    inventoryLoading.value = false
  }
}
// The catalog and the accepted device modes can both change on a watchdog tick.
const ndms = ref<NdmsPolicyStatus>()
const ndmsLoading = ref(false)
let ndmsRequest = 0
async function loadNdmsAndDevices() {
  const request = ++ndmsRequest
  ndmsLoading.value = true
  const [catalog, devices] = await Promise.allSettled([api.ndmsPolicy(), store.refreshDevices()])
  if (request !== ndmsRequest) return
  ndms.value = catalog.status === 'fulfilled'
    ? catalog.value
    : { state: 'unavailable', policies: [], reason: 'read' }
  ndmsLoading.value = false
  if (devices.status === 'rejected') message.warning(t('clients.refreshDevicesFailed'))
}

onMounted(() => {
  // Removing a focused control may not send focusout to its row.
  focusObserver = new MutationObserver(() => {
    const row = editing.value?.row
    if (row && (!row.isConnected || !row.contains(row.ownerDocument.activeElement))) editing.value = undefined
  })
  if (clientTable.value) focusObserver.observe(clientTable.value, { childList: true, subtree: true })
  return refresh()
})
onBeforeUnmount(() => {
  focusObserver?.disconnect()
  ndmsRequest++
})

// Refresh after Apply while this view is mounted; entering it also reads changes
// applied elsewhere.
watch(() => store.state.saved, (next, previous) => {
  // Logout clears the snapshot; it must not start new authenticated reads.
  if (!next || next === previous) return
  void loadNdmsAndDevices()
  if (openSources.value) void loadDirectSources()
})

function refresh() {
  void loadInventory()
  if (openSources.value) void loadDirectSources()
  return loadNdmsAndDevices()
}

// Every record can resolve a configured row, but only observed ones feed
// discovery: an offline synthesized record must not invent an address.
const deviceRecords = computed(() => deviceIndex(store.state.devices))
const observed = computed(() => observedDevices(store.state.devices))
const discoveryContext = computed(() => ({
  inventory: inventory.value,
  onlineIPs: new Map(observed.value.map(device => [normalizeMAC(device.mac), device.ip])),
  bindingUnresolved: new Set(observed.value.filter(device => device.binding_unresolved).map(device => normalizeMAC(device.mac))),
}))

const detected = computed(() => !cfg.value ? [] : discoveredSubnets.value.map((subnet) => ({
  subnet,
  ...discoveredLANState(cfg.value, subnet, discoveryContext.value),
  key: `lan:${subnet.cidr}`,
  label: subnet.devices.map((device) => {
    const label = routerInterfaceName(device)
    return label === device.name ? label : `${label} (${device.name})`
  }).join(', '),
})).sort((a, b) => a.subnet.cidr.localeCompare(b.subnet.cidr)))

const networkKeys = new WeakMap<Network, string>()
let nextNetworkKey = 0
function networkKey(net: Network) {
  const key = networkKeys.get(net) ?? `policy:${nextNetworkKey++}`
  networkKeys.set(net, key)
  return key
}

function setDetectedMode(entry: (typeof detected.value)[number], mode?: Mode) {
  if (!inventoryReady.value) return
  setDiscoveredLANMode(cfg.value, entry.subnet, routerInterfaceName(entry.subnet.devices[0]), mode, discoveryContext.value)
}

const clientKeys = new WeakMap<Client, string>()
const discoveredClientKeys = new Map<string, string>()
let nextClientKey = 0
function clientKey(client: Client) {
  const raw = toRaw(client)
  const found = clientKeys.get(raw)
  if (found) return found
  const key = `c:${nextClientKey++}`
  clientKeys.set(raw, key)
  return key
}

// A discovered row owns a key until it becomes a draft client. The next
// discovery of that MAC then gets a different key from the edited client.
function discoveredClientKey(mac: string) {
  const found = discoveredClientKeys.get(mac)
  if (found) return found
  const key = `d:${nextClientKey++}`
  discoveredClientKeys.set(mac, key)
  return key
}

// Combines a configured client with its discovered address and online state.
interface Row {
  key: string
  client?: Client
  device?: Device
  ip: string
  mac: string
}

type PolicyRow = Row & {
  network?: Network
  detectedLAN: boolean
  policy: ClientRoutingPolicy
  effective: ClientRoutingPolicy
  suppressed: boolean
  bindingUnresolved: boolean
}

interface Section {
  net?: Network
  detected?: (typeof detected.value)[number]
  key: string
  renderKey: string
  invalidCIDR: boolean
  rows: PolicyRow[]
  total: number
  inherited: number
}

function section(key: string, net?: Network, discovered?: Section['detected']): Section {
  return { key, renderKey: key, net, detected: discovered, invalidCIDR: !!net && !isLANNetworkCIDR(net.cidr), rows: [], total: 0, inherited: 0 }
}

// Merge configured and ARP-discovered devices, deduplicating by MAC.
const rows = computed<Row[]>(() => {
  const out: Row[] = []
  const seen = new Set<string>()
  for (const c of cfg.value.clients!) {
    const mac = normalizeMAC(c.mac)
    seen.add(mac)
    const d = deviceRecords.value.get(mac)
    out.push({ key: clientKey(c), client: c, device: d, ip: c.ip || d?.ip || '', mac })
  }
  for (const d of observed.value) {
    const mac = normalizeMAC(d.mac)
    if (!seen.has(mac)) out.push({ key: discoveredClientKey(mac), device: d, ip: d.ip, mac })
  }
  return out
})

const sections = computed(() => {
  const nets = cfg.value.networks!
  const detectedRows = detected.value.map(entry => section(entry.key, entry.network, entry))
  const byNetwork = new Map<Network, Section>()
  for (const sec of detectedRows) {
    if (sec.net) byNetwork.set(sec.net, sec)
  }
  const manual = nets.flatMap(net => {
    if (byNetwork.has(net)) return []
    const sec = section(networkKey(net), net)
    byNetwork.set(net, sec)
    return [sec]
  })
  const other = section('_other')
  const list = [...detectedRows, ...manual, other]
  const pin = editing.value
  const pinnedSection = pin && (
    list.find(sec => sec.key === pin.section && sec.net === pin.net) ??
    (pin.net && byNetwork.get(pin.net))
  )
  // Keep the focused configured section's fragment through a change in discovery,
  // without changing the section keys used by controls or keeping old inventory.
  if (pin && pinnedSection && !list.some(sec => sec !== pinnedSection && sec.key === pin.renderKey)) {
    pinnedSection.renderKey = pin.renderKey
  }
  const needle = q.value.trim().toLowerCase()
  for (const r of rows.value) {
    // A pinned static IP still identifies the network even when ARP sees
    // several bindings for the MAC.
    const bindingUnresolved = deviceOnline(r.device) && !!r.device?.binding_unresolved && !r.client?.ip
    const network = bindingUnresolved ? undefined : policyNetwork(nets, r.ip)
    const group = (network ? byNetwork.get(network) : detectedRows.find(sec => r.ip && inNet(r.ip, sec.detected!.subnet.cidr))) ?? other
    const fixed = pin?.key === r.key ? pinnedSection : undefined
    const view = clientRoutingView(
      r.client, network, r.device?.address_conflict, bindingUnresolved, r.device,
    )
    group.total++
    if (view.effective.source === 'network') group.inherited++
    if (fixed || !needle || deviceMatches(needle, r.client, r.device, r.ip, r.mac)) {
      (fixed ?? group).rows.push({
        ...r, network, detectedLAN: !!group.detected, policy: view.saved,
        effective: view.effective, suppressed: view.suppressed, bindingUnresolved,
      })
    }
  }
  for (const sec of list) {
    sec.rows = orderClients(sec.rows, order.value, locale.value, rowName, connectionText, r => deviceOnline(r.device))
    if (pin && pinnedSection === sec) {
      // Keep surviving siblings in place so the renderer does not move the
      // focused row. New rows follow them in the current sort order.
      const position = (r: PolicyRow) => pin.rowOrder.get(r.key) ?? Number.MAX_SAFE_INTEGER
      sec.rows.sort((a, b) => position(a) - position(b))
    }
  }
  const visible = other.rows.length ? list : list.slice(0, -1)
  if (pin?.net && pinnedSection) {
    // A keyed fragment can still lose focus if the renderer moves it. Preserve
    // the existing section order only while this configured row is being edited.
    const position = (sec: Section) => pin.sectionOrder.get(sec.net ?? sec.key) ?? Number.MAX_SAFE_INTEGER
    return visible.sort((a, b) => position(a) - position(b))
  }
  return visible
})

function networkOn(sec: Section) {
  return !!sec.net && sec.net.mode !== 'off'
}

function manuallyEditing(sec: Section) {
  return !!sec.detected && manualLANEdits.has(sec.key)
}

function networkRoute(net?: Network) {
  return networkRoutingMode(net, net && rememberedNetworkModes.get(net))
}

function enablingNetworkMode(sec: Section) {
  return networkParticipationMode(sec.net, sec.net && rememberedNetworkModes.get(sec.net), knownTarget)
}

function networkParticipationDisabled(sec: Section) {
  const canEdit = sec.detected ? inventoryReady.value : canEditManually.value
  return !canEdit || (!networkOn(sec) &&
    (!enablingNetworkMode(sec) || (!!sec.detected?.blocked && !manuallyEditing(sec))))
}

function setNetworkParticipation(sec: Section, on: boolean) {
  if (networkParticipationDisabled(sec)) return
  const mode = on ? enablingNetworkMode(sec) : 'off'
  if (!mode) return
  if (!on && sec.net) rememberedNetworkModes.set(sec.net, networkRoute(sec.net))
  if (sec.detected && !manuallyEditing(sec)) {
    setDetectedMode(sec.detected, mode)
  } else {
    const subnet = sec.detected && { name: sec.detected.label, cidr: sec.detected.subnet.cidr }
    setManualNetworkMode(cfg.value.networks!, sec.net, mode, subnet)
  }
}

function networkRoutingDisabled(sec: Section) {
  return sec.detected
    ? !inventoryReady.value || (!!sec.detected.blocked && !manuallyEditing(sec))
    : !canEditManually.value
}

function chooseNetworkMode(sec: Section, mode: RoutingMode) {
  if (!sec.net || networkRoutingDisabled(sec)) return
  if (!networkOn(sec)) {
    rememberedNetworkModes.set(sec.net, mode)
  } else {
    setNetworkRouting(sec, mode, sec.net.target || firstConnection.value)
  }
}

function setNetworkRouting(sec: Section, mode: RoutingMode, target?: string) {
  const next = networkRoutingPolicy(sec.net, mode, networkOn(sec), knownTarget(target))
  if (sec.net && next && !networkRoutingDisabled(sec)) Object.assign(sec.net, next)
}

function canChooseFull(current?: string, canReplace = false) {
  return !!knownTarget(current) || ((!current || canReplace) && !!firstConnection.value)
}

function networkParticipationLabel(sec: Section) {
  return t('clients.detectedParticipation', {
    name: sec.net?.name || sec.detected?.label || t('clients.newNetwork'),
    cidr: sec.detected?.subnet.cidr || sec.net?.cidr || '—',
  })
}

function nextClientParticipation(r: PolicyRow, on: boolean) {
  return participationPolicy({ mode: r.policy.mode, target: r.policy.editableTarget }, on, knownTarget)
}

function clientParticipationDisabled(r: PolicyRow) {
  // Enabling a suppressed positive override cannot take effect.
  if (r.suppressed) return r.effective.mode === 'off'
  return r.policy.mode === 'off' && !nextClientParticipation(r, true)
}

function rowName(r: Row) {
  return deviceDisplayName(r.client, r.device, r.ip, r.mac)
}

function connectionText(r: PolicyRow) {
  const target = displayedClientTarget(r.effective)
  if (target) return targetLabel(target)
  return r.effective.mode === 'split' ? t('clients.byRuleGroups') : t('clients.directNoTunnel')
}

function suppressionNote(r: PolicyRow) {
  return r.bindingUnresolved
    ? t('clients.bindingUnresolvedInactive')
    : t('clients.addressConflictInactive', { ip: r.ip || '—' })
}

function suppressionFallback(r: PolicyRow) {
  if (r.bindingUnresolved) return t('clients.bindingUnresolvedNetwork')
  return r.network
    ? t('clients.addressConflictNetwork', { mode: modeText(r.effective.mode) })
    : t('clients.addressConflictNoNetwork')
}

// Row controls show the effective policy; a suppressed override is called out separately.
function clientRoute(r: PolicyRow) {
  return selectedRouting({ mode: r.effective.mode, target: r.effective.editableTarget })
}

function resetClientRouting(r: PolicyRow) {
  const clients = cfg.value.clients!
  const editorOnly = !!r.client && isEditorOnlyClient(r.client)
  resetClientOverride(clients, r.client, editorOnly)
  if (editorOnly && r.client && !clients.includes(r.client)) discoveredClientKeys.set(r.mac, r.key)
}

// With NDMS synchronization configured, removing an override may hand the
// device to the NDMS policy or to its network, depending on NDMS membership.
function resetRoutingLabel() {
  return t(hasNdmsProfiles.value ? 'clients.resetRoutingAuto' : 'clients.resetRouting')
}

// Create a draft override only when a discovered device is edited.
function ensureClient(r: Row): Client {
  if (r.client) return r.client
  const c: Client = { name: '', mac: r.mac }
  // Keep the row and its open editor stable on the first discovered-device edit.
  clientKeys.set(c, r.key)
  discoveredClientKeys.delete(r.mac)
  markEditorOnlyClient(c)
  cfg.value.clients!.push(c)
  return c
}

function setClientSource(r: PolicyRow, key: DirectSourceKey, value: string) {
  if (value) {
    ensureClient(r)[key] = value
  } else if (r.client) {
    delete r.client[key]
    // Returning a new, source-only row to inherit must not leave a draft change.
    if (isEditorOnlyClient(r.client) && !clientOverridesPolicy(r.client) && !hasDirectSource(r.client)) {
      const clients = cfg.value.clients!
      const index = clients.indexOf(r.client)
      if (index >= 0) {
        discoveredClientKeys.set(r.mac, r.key)
        clients.splice(index, 1)
      }
    }
  }
}

function setClientName(r: Row, name: string) {
  if (!r.client) return
  r.client.name = name
  markConfiguredClient(r.client)
}

function setClientMac(r: Row, mac: string) {
  if (!r.client) return
  r.client.mac = mac
  markConfiguredClient(r.client)
}

function setParticipation(r: PolicyRow, on: boolean) {
  const next = nextClientParticipation(r, on)
  if (next) Object.assign(ensureClient(r), next)
}

function setClientRouting(r: PolicyRow, mode: RoutingMode, target = r.policy.editableTarget || firstConnection.value) {
  if (mode === clientRoute(r) && (mode === 'split' || target === r.policy.editableTarget)) return
  const next = routingPolicy(mode, r.policy.mode !== 'off', knownTarget(target))
  if (next) Object.assign(ensureClient(r), next)
}

// A connection choice changes only the target; the mode stays inherited or explicit.
function setClientTarget(r: PolicyRow, target: string) {
  if (target === r.effective.editableTarget) return
  const next = clientTargetOverride(target, knownTarget)
  if (next) Object.assign(ensureClient(r), next)
}

function removeClient(r: PolicyRow) {
  if (!r.client) return
  dialog.warning({
    title: t('clients.removeTitle'),
    content: t(r.network ? 'clients.removeText' : 'clients.removeWithoutNetwork'),
    positiveText: t('clients.remove'),
    negativeText: t('common.cancel'),
    onPositiveClick: () => {
      cfg.value.clients!.splice(cfg.value.clients!.indexOf(r.client!), 1)
    },
  })
}

function addNetworkManually() {
  manualOverride.value = true
  addNetwork()
}

function addNetwork() {
  cfg.value.networks!.push({ name: t('clients.newNetwork'), cidr: '', mode: 'off' })
}

function addClient() {
  cfg.value.clients!.push({ name: t('clients.newDevice'), mac: '', mode: '' })
}

function modeText(m: string) {
  return m === 'full' ? t('clients.mFull') : m === 'split' ? t('clients.mSplit') : t('clients.mOff')
}
</script>

<template>
  <div>
    <div class="page-head">
      <div>
        <h1><Users :size="24" class="title-icon" /> {{ t('nav.clients') }}</h1>
        <p>{{ t('clients.intro') }}</p>
      </div>
    </div>

    <div class="toolbar">
      <NInput v-model:value="q" class="client-search" :placeholder="t('clients.search')" clearable size="small">
        <template #prefix><Search :size="14" /></template>
      </NInput>
      <select v-model="order" class="route-select client-order" :aria-label="t('clients.sort')">
        <option value="">{{ t('clients.defaultOrder') }}</option>
        <template v-for="col in clientColumns" :key="col">
          <option :value="col">{{ titles[col] }} ↑</option>
          <option :value="`-${col}`">{{ titles[col] }} ↓</option>
        </template>
      </select>
      <NTooltip><template #trigger><NButton size="small" type="info" :aria-label="t('clients.addDevice')" @click="addClient"><template #icon><UserPlus :size="15" /></template></NButton></template>{{ t('clients.addDevice') }}</NTooltip>
      <NTooltip><template #trigger><NButton size="small" :aria-label="t('clients.newNetwork')" @click="addNetwork"><template #icon><Plus :size="15" /></template></NButton></template>{{ t('clients.newNetwork') }}</NTooltip>
      <NTooltip><template #trigger><NButton size="small" :aria-label="t('clients.refresh')" @click="refresh"><template #icon><RefreshCw :size="15" /></template></NButton></template>{{ t('clients.refresh') }}</NTooltip>
      <VPNNetworkHints :inventory="inventory" :loading="inventoryLoading" :failed="inventoryFailed" @manual="addNetworkManually" />
    </div>
    <details v-if="detected.length" class="discovery-help">
      <summary>{{ t('clients.detectedHelp') }}</summary>
      <p>
        {{ t('clients.detectedHint') }}
        <template v-if="sections.some(sec => sec.net && sec.detected)"> {{ t('clients.detectedCIDRHint') }}</template>
      </p>
    </details>
    <p v-if="inventoryFailed" class="hint" role="status">{{ t('clients.discoveryFailed') }}</p>
    <p v-else-if="!inventoryReady && !inventoryLoading" class="hint" role="status">{{ t('clients.discoveryEmpty') }}</p>
    <NButton v-if="!inventoryReady && !inventoryLoading && !manualOverride" text type="info" @click="manualOverride = true">
      {{ t('clients.editWithoutDiscovery') }}
    </NButton>

    <NdmsPolicyPanel :status="ndms" :loading="ndmsLoading" @refresh="loadNdmsAndDevices" />

    <div ref="clientTable" class="table">
      <div class="thead">
        <span class="sort-head">
          <button v-for="col in (['name', 'online'] as const)" :key="col" type="button" @click="cycle(col)">
            {{ titles[col] }}{{ order === col ? ' ↑' : order === `-${col}` ? ' ↓' : '' }}
          </button>
        </span>
        <button v-for="col in (['ip', 'mac', 'connection'] as const)" :key="col" type="button" @click="cycle(col)">
          {{ titles[col] }}{{ order === col ? ' ↑' : order === `-${col}` ? ' ↓' : '' }}
        </button>
        <span>{{ t('clients.routingMode') }}</span><span class="c">{{ t('clients.thPart') }}</span><span class="r">{{ t('clients.thActions') }}</span>
      </div>

      <template v-for="sec in sections" :key="sec.renderKey">
        <div class="section">
          <button type="button" class="toggle" :aria-label="t(closed[sec.key] ? 'clients.expandGroup' : 'clients.collapseGroup', { name: sec.net?.name || sec.detected?.label || t('clients.outside') })" :aria-expanded="!closed[sec.key]" :aria-controls="`clients-${sec.key}`" @click="closed[sec.key] = !closed[sec.key]">
            <ChevronRight v-if="closed[sec.key]" :size="15" aria-hidden="true" /><ChevronDown v-else :size="15" aria-hidden="true" />
          </button>
          <NetIcon :size="16" class="net-icon" />
          <template v-if="sec.net">
            <NInput v-model:value="sec.net.name" size="tiny" class="net-name" :input-props="{ 'aria-label': t('clients.networkName') }" />
            <span v-if="sec.detected || !canEditManually" class="chip mono">{{ sec.detected?.subnet.cidr ?? (sec.net.cidr || '—') }}</span>
            <div v-else class="net-field">
              <NInput
                v-model:value="sec.net.cidr"
                size="tiny"
                class="mono net-cidr"
                placeholder="192.168.1.0/24"
                :status="sec.invalidCIDR ? 'error' : undefined"
                :input-props="{
                  'aria-label': t('clients.networkCIDR'),
                  'aria-invalid': sec.invalidCIDR,
                  'aria-describedby': sec.invalidCIDR ? `${sec.key}-cidr-error` : undefined,
                }"
              />
              <small v-if="sec.invalidCIDR" :id="`${sec.key}-cidr-error`" class="source-error">{{ t('clients.invalidNetworkCIDR') }}</small>
            </div>
            <span class="group-count muted">{{ t('clients.inheritanceCount', { n: sec.inherited, total: sec.total }) }}</span>
            <button
              type="button"
              class="source-trigger"
              :aria-label="t('directSources.openFor', { name: sec.net.name || sec.net.cidr })"
              :aria-expanded="openSources === sec.key"
              :aria-controls="openSources === sec.key ? sourcePanelID(sec.key) : undefined"
              @click="toggleDirectSources(sec.key)"
            >
              <ChevronDown :size="14" aria-hidden="true" />
              {{ t('directSources.title') }}
              <span v-if="hasDirectSource(sec.net)" class="source-set" aria-hidden="true" />
            </button>
            <span class="spacer" />
            <label v-if="sec.detected || canEditManually" class="net-field">
              <small class="muted">{{ t('clients.routingMode') }}</small>
              <select
                class="route-select"
                :aria-label="t('clients.routingModeFor', { name: sec.net.name })"
                :value="networkRoute(sec.net)"
                :disabled="networkRoutingDisabled(sec)"
                @change="chooseNetworkMode(sec, ($event.target as HTMLSelectElement).value as RoutingMode)"
              >
                <option value="split">{{ t('mode.split') }}</option>
                <option value="full" :disabled="!canChooseFull(sec.net.target, !networkOn(sec))">{{ t('mode.full') }}</option>
              </select>
              <small v-if="!networkOn(sec) && networkRoute(sec.net) === 'full'" class="muted">{{ t('clients.draftModeOnly') }}</small>
            </label>
            <span v-else class="muted">{{ modeText(sec.net.mode) }}</span>
            <label v-if="networkRoute(sec.net) === 'full' && (sec.detected || canEditManually)" class="net-field">
              <small class="muted">{{ t('groups.colTarget') }}</small>
              <select
                class="route-select"
                :aria-label="t('clients.connectionFor', { name: sec.net.name })"
                :value="sec.net.target || ''"
                :disabled="networkRoutingDisabled(sec)"
                @change="setNetworkRouting(sec, 'full', ($event.target as HTMLSelectElement).value)"
              >
                <option value="" disabled>{{ t('clients.connection') }}</option>
                <option v-for="choice in connectionChoices(sec.net.target)" :key="choice.value" :value="choice.value">{{ choice.label }}</option>
              </select>
            </label>
          </template>
          <template v-else-if="sec.detected">
            <b>{{ sec.detected.label }}</b>
            <span class="muted">({{ sec.total }})</span>
            <span class="chip mono">{{ sec.detected.subnet.cidr }}</span>
            <span class="spacer" />
            <span class="muted">{{ t('clients.detectedLAN') }} · {{ t('clients.unconfiguredNetwork') }}</span>
          </template>
          <template v-else>
            <b>{{ t('clients.outside') }}</b>
            <span class="muted">({{ sec.total }})</span>
          </template>
          <template v-if="sec.net || sec.detected">
            <span v-if="sec.detected && sec.net" class="muted">{{ sec.detected.label }}</span>
            <div class="part net-part">
              <NSwitch
                size="medium"
                :aria-label="networkParticipationLabel(sec)"
                :value="networkOn(sec)"
                :disabled="networkParticipationDisabled(sec)"
                :aria-disabled="networkParticipationDisabled(sec)"
                @update:value="(on: boolean) => setNetworkParticipation(sec, on)"
              />
              <small :class="networkOn(sec) ? 'ok' : 'muted'">{{ networkOn(sec) ? t('clients.participates') : t('mode.off') }}</small>
            </div>
            <NButton v-if="sec.net" size="small" quaternary type="error" :aria-label="t('clients.deleteNetworkFor', { name: sec.net.name })" @click="cfg.networks!.splice(cfg.networks!.indexOf(sec.net!), 1)">
              <template #icon><Trash2 :size="14" /></template>
            </NButton>
          </template>
        </div>

        <div v-if="sec.net && openSources === sec.key" class="network-sources">
          <DirectSourceFields
            :id="sourcePanelID(sec.key)"
            scope="network"
            :settings="sec.net"
            :addresses="sourceAddresses"
            :loading="sourcesLoading"
            :failed="sourcesFailed"
            :off="!networkOn(sec)"
            @change="(key, value) => setNetworkSource(sec.net!, key, value)"
            @refresh="loadDirectSources"
          />
        </div>

        <div v-if="sec.detected && (sec.detected.blocked || manuallyEditing(sec))" class="trow empty muted">
          <template v-if="sec.detected.blocked">{{ t(`clients.discoveryBlocked.${sec.detected.blocked}`) }}</template>
          {{ t('clients.manualPolicyOnly') }}
          <NButton v-if="!manuallyEditing(sec)" size="small" text type="info" :disabled="!inventoryReady" @click="manualLANEdits.add(sec.key)">
            {{ t('clients.editManually') }}
          </NButton>
        </div>
        <div v-else-if="sec.detected?.active && !sec.detected.ingress" class="trow empty muted">
          {{ t('clients.policyMissingIngress') }}
          <NButton size="small" text type="info" :disabled="!inventoryReady" @click="setDetectedMode(sec.detected!, sec.net?.mode)">
            {{ t('clients.addIngress') }}
          </NButton>
        </div>

        <div v-show="!closed[sec.key]" :id="`clients-${sec.key}`">
          <div v-for="r in sec.rows" :key="r.key" class="trow"
            @focusin="startEdit($event, r.key, sec)" @focusout="finishEdit">
            <span class="name">
              <i :class="['dot', deviceOnline(r.device) ? 'on' : 'off']" :title="deviceOnline(r.device) ? t('clients.online') : t('clients.offline')" />
              <span class="device-identity">
                <NInput v-if="r.client" :value="r.client.name" size="tiny" :placeholder="deviceDisplayName(undefined, r.device, r.ip, r.mac)" :input-props="{ 'aria-label': t('clients.thName') }" @update:value="(name: string) => setClientName(r, name)" />
                <span v-else>{{ rowName(r) }}</span>
                <small v-if="r.device?.router_label && r.client?.name" class="muted">{{ t('clients.routerLabel', { name: r.device.router_label }) }}</small>
                <small v-if="r.device?.hostname && (r.client?.name || r.device.router_label)" class="muted">{{ t('clients.discoveredName', { name: r.device.hostname, source: r.device.hostname_source === 'dhcp' ? 'DHCP' : 'DNS' }) }}</small>
                <span v-if="r.effective.source === 'mixed'" class="muted">
                  {{ t(r.effective.mode === 'full' ? 'clients.inheritedModeOwnConnection' : 'clients.inheritedModeUnusedConnection') }}
                </span>
                <span v-else-if="r.effective.source === 'none' && !r.bindingUnresolved" class="muted">
                  {{ t(r.detectedLAN ? 'clients.unconfiguredNetwork' : 'clients.noMatchingNetwork') }}
                </span>
                <span v-else-if="r.bindingUnresolved && !r.suppressed" class="muted">{{ t('clients.bindingUnresolvedHint') }}</span>
                <small v-if="r.effective.source === 'ndms'" class="muted">{{ t('clients.ndmsSourceUnnamed') }}</small>
                <small v-else-if="r.effective.source === 'network'" class="muted">{{ t('clients.inheritsNetwork') }}</small>
                <small v-else-if="r.effective.source === 'own'" class="muted">{{ t('clients.clientOverride') }}</small>
                <small v-if="hasNdmsProfiles && !r.suppressed && clientOverridesPolicy(r.client)" class="muted">
                  {{ t('clients.ndmsManualWins') }}
                </small>
                <small v-if="r.suppressed" class="conflict-note">
                  {{ suppressionNote(r) }}
                  {{ suppressionFallback(r) }}
                </small>
                <NButton
                  v-if="canResetClientOverride(r.client, r.network, r.suppressed, hasNdmsProfiles)"
                  class="reset-routing"
                  text
                  size="small"
                  type="info"
                  :aria-label="t('clients.resetRoutingFor', { name: rowName(r) })"
                  @click="resetClientRouting(r)"
                >{{ resetRoutingLabel() }}</NButton>
                <button
                  type="button"
                  class="source-trigger"
                  :aria-label="t('directSources.openFor', { name: rowName(r) })"
                  :aria-expanded="openSources === r.key"
                  :aria-controls="openSources === r.key ? sourcePanelID(r.key) : undefined"
                  @click="toggleDirectSources(r.key)"
                >
                  <ChevronDown :size="14" aria-hidden="true" />
                  {{ t('directSources.title') }}
                  <span v-if="hasDirectSource(r.client)" class="source-set" aria-hidden="true" />
                </button>
              </span>
            </span>
            <span class="row-field">
              <small class="m-label muted">{{ t('clients.thIP') }}</small>
              <span><span class="chip mono">{{ r.ip || '—' }}</span></span>
              <small v-if="!isLANClientIP(r.client?.ip)" class="source-error">{{ t('clients.invalidStaticIPv4') }}</small>
            </span>
            <span class="row-field">
              <small class="m-label muted">{{ t('clients.thMAC') }}</small>
              <NInput v-if="r.client" :value="r.client.mac" size="tiny" class="mono" placeholder="aa:bb:cc:dd:ee:ff" :input-props="{ 'aria-label': t('clients.thMAC') }" @update:value="(mac: string) => setClientMac(r, mac)" />
              <span v-else class="chip mono">{{ r.mac }}</span>
            </span>
            <span class="row-field">
              <small class="m-label muted">{{ t('groups.colTarget') }}</small>
              <select
                v-if="clientRoute(r) === 'full'"
                class="route-select"
                :aria-label="t('clients.connectionFor', { name: rowName(r) })"
                :value="r.effective.editableTarget || ''"
                :disabled="r.suppressed"
                @change="setClientTarget(r, ($event.target as HTMLSelectElement).value)"
              >
                <option value="" disabled>{{ t('clients.directNoTunnel') }}</option>
                <option v-for="choice in connectionChoices(r.effective.editableTarget)" :key="choice.value" :value="choice.value">{{ choice.label }}</option>
              </select>
              <span v-else class="conn-text">
                {{ connectionText(r) }}
              </span>
            </span>
            <span class="row-field">
              <small class="m-label muted">{{ t('clients.routingMode') }}</small>
              <select
                class="route-select"
                :aria-label="t('clients.routingModeFor', { name: rowName(r) })"
                :value="clientRoute(r)"
                :disabled="r.suppressed"
                @change="setClientRouting(r, ($event.target as HTMLSelectElement).value as RoutingMode)"
              >
                <option value="split">{{ t('mode.split') }}</option>
                <option value="full" :disabled="!canChooseFull(r.policy.editableTarget)">{{ t('mode.full') }}</option>
              </select>
            </span>
            <div class="c part">
              <NSwitch
                size="medium"
                :aria-label="t('clients.clientParticipation', { name: rowName(r) })"
                :value="r.effective.mode !== 'off'"
                :disabled="clientParticipationDisabled(r)"
                :aria-disabled="clientParticipationDisabled(r)"
                @update:value="(v: boolean) => setParticipation(r, v)"
              />
              <small :class="r.effective.mode !== 'off' ? 'ok' : 'muted'">{{ r.effective.mode !== 'off' ? t('clients.participates') : t('mode.off') }}</small>
            </div>
            <span class="r">
              <NButton v-if="r.client" size="tiny" quaternary type="error" :aria-label="t('clients.removeAria')" @click="removeClient(r)">
                <template #icon><Trash2 :size="14" /></template>
              </NButton>
            </span>
            <DirectSourceFields
              v-if="openSources === r.key && !closed[sec.key]"
              :id="sourcePanelID(r.key)"
              class="client-sources"
              scope="client"
              :settings="r.client"
              :network="r.network"
              :addresses="sourceAddresses"
              :loading="sourcesLoading"
              :failed="sourcesFailed"
              :off="r.effective.mode === 'off'"
              :unresolved="!r.ip || (!r.client?.ip && (r.bindingUnresolved || r.device?.address_conflict))"
              @change="(key, value) => setClientSource(r, key, value)"
              @refresh="loadDirectSources"
            />
          </div>
          <div v-if="!sec.rows.length" class="trow empty muted">
            {{ t('clients.noDevices') }}
          </div>
        </div>
      </template>
    </div>
    <p class="hint">{{ t('clients.hint') }}</p>
  </div>
</template>

<style scoped>
.device-identity { display:flex; flex-direction:column; min-width:0; gap:3px; overflow-wrap:anywhere; }
.sort-head { display:flex; flex-wrap:wrap; gap:8px; }
.thead button { background:none; border:0; color:inherit; font:inherit; text-transform:inherit; padding:4px 0; cursor:pointer; text-align:start; }
.thead button:hover { color:var(--text); }
.route-select.client-order { width:auto; max-width:100%; }
.device-identity small { overflow-wrap:anywhere; }
.conflict-note { color: var(--warn); }
.source-error { color: var(--bad); }
.source-trigger {
  display: inline-flex;
  align-items: center;
  align-self: flex-start;
  gap: 5px;
  min-height: 32px;
  max-width: 100%;
  padding: 3px 6px;
  color: var(--muted);
  background: transparent;
  border: 1px solid transparent;
  border-radius: 5px;
  cursor: pointer;
  font: inherit;
  font-size: 12px;
  text-align: start;
}
.source-trigger svg { flex: none; }
.source-trigger:hover, .source-trigger[aria-expanded='true'] {
  color: var(--text);
  border-color: var(--line);
}
.source-trigger[aria-expanded='true'] svg { transform: rotate(180deg); }
.source-trigger:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
.source-set { width: 5px; height: 5px; flex: none; border-radius: 50%; background: var(--accent); }
.network-sources {
  padding: 8px 14px 14px;
  border-bottom: 1px solid var(--line);
  background: color-mix(in srgb, var(--muted) 4%, var(--card));
}
.client-sources { grid-column: 1 / -1; }
.title-icon {
  color: #60a5fa;
}
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
}
.client-search {
  flex: 1 1 280px;
}
.discovery-help {
  margin-bottom: 12px;
  font-size: 12px;
  color: var(--muted);
}
.discovery-help summary {
  width: fit-content;
  cursor: pointer;
}
.discovery-help p {
  margin: 6px 0 0;
  max-width: 76ch;
}
.table {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 10px;
  overflow: hidden;
  font-size: 13px;
}
.thead,
.trow {
  display: grid;
  grid-template-columns: minmax(0, 2.3fr) minmax(0, 1.1fr) minmax(0, 1.35fr) minmax(0, 1.5fr) minmax(0, 1.35fr) minmax(0, 1.1fr) 56px;
  gap: 12px;
  align-items: center;
  padding: 8px 14px;
}
.thead {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--muted);
  border-bottom: 1px solid var(--line);
}
.trow {
  border-bottom: 1px solid var(--line);
}
.trow:hover {
  background: rgba(148, 163, 184, 0.05);
}
.section {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 8px 14px;
  background: color-mix(in srgb, var(--muted) 8%, var(--card));
  border-bottom: 1px solid var(--line);
}
.toggle {
  background: none;
  border: 0;
  color: var(--muted);
  cursor: pointer;
  display: grid;
  place-items: center;
  min-width: 32px;
  min-height: 32px;
}
.net-icon {
  color: #60a5fa;
}
.net-name {
  max-width: 200px;
}
.net-cidr {
  max-width: 150px;
}
.net-field {
  display: grid;
  min-width: 122px;
  max-width: 220px;
  gap: 3px;
}
.group-count {
  font-variant-numeric: tabular-nums;
}
.reset-routing {
  align-self: flex-start;
}
.route-select {
  width: 100%;
  min-width: 0;
  min-height: 32px;
  appearance: none;
  padding: 4px 24px 4px 6px;
  border: 1px solid var(--line);
  border-radius: 4px;
  background:
    linear-gradient(45deg, transparent 50%, currentColor 51%) right 11px center / 4px 4px no-repeat,
    linear-gradient(135deg, currentColor 50%, transparent 51%) right 7px center / 4px 4px no-repeat,
    var(--card);
  color: inherit;
  font: inherit;
}
.route-select:disabled {
  opacity: 0.7;
}
@media (forced-colors: active) {
  .route-select { appearance: auto; }
}
.route-select:focus-visible,
.discovery-help summary:focus-visible,
.toggle:focus-visible {
  outline: 2px solid currentColor;
  outline-offset: -2px;
}
.row-field {
  min-width: 0;
  overflow-wrap: anywhere;
}
.spacer {
  flex: 1;
}
.name {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex: none;
}
.dot.on {
  background: var(--ok);
}
.dot.off {
  background: var(--muted);
  opacity: 0.5;
}
.chip {
  border: 1px solid var(--line);
  border-radius: 4px;
  padding: 2px 6px;
}
.trow .chip {
  overflow-wrap: anywhere;
}
.conn-text {
  font-size: 12px;
}
.c {
  text-align: center;
}
.r {
  text-align: right;
}
.part {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
}
.net-part {
  white-space: nowrap;
}
.ok {
  color: var(--ok);
}
.empty {
  display: block;
  font-size: 12px;
}
.hint {
  font-size: 12px;
  color: var(--muted);
  margin-top: 12px;
}
.m-label {
  display: none;
}
/* Narrow screens show device rows as labeled, two-column cards. */
@media (max-width: 1000px) {
  .thead {
    display: none;
  }
  .trow {
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    padding: 10px 12px;
    border-bottom: 1px solid var(--line);
  }
  .c,
  .part {
    text-align: left;
    justify-content: flex-start;
  }
  .name {
    grid-column: 1 / -1;
  }
  .row-field {
    display: grid;
    gap: 4px;
  }
  .m-label {
    display: block;
  }
  .net-name {
    max-width: none;
    flex: 1 1 140px;
  }
  .net-cidr {
    max-width: none;
    flex: 1 1 130px;
  }
  .section .spacer {
    display: none;
  }
  .net-field {
    flex: 1 1 120px;
  }
  .reset-routing,
  .source-trigger,
  .route-select,
  .toggle {
    min-height: 44px;
  }
  .toggle,
  .part :deep([role='switch']) {
    min-width: 44px;
  }
  .part :deep([role='switch']) {
    min-height: 44px;
    display: inline-flex;
    align-items: center;
  }
}
</style>
