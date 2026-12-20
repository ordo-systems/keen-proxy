<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, toRaw, watch } from 'vue'
import { useDialog } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { Users } from '@lucide/vue'
import {
  store, selectableConnections, selectableSubscriptions, targetLabel, isEditorOnlyClient, markConfiguredClient, markEditorOnlyClient,
} from '../composables/store'
import type { Client, Mode, Network } from '../types'
import { clientOrder, deviceDisplayName, deviceMatches, orderClients, type ClientColumn, type ClientOrder } from '../domain/deviceNames'
import { deviceIndex, deviceOnline, observedDevices } from '../domain/deviceIndex'
import { normalizeMAC } from '../utils/mac.ts'
import { discoveredLANState, inNet, isLANNetworkCIDR, setDiscoveredLANMode } from '../domain/lanDiscovery'
import { routerInterfaceName } from '../domain/routerInterface'
import { ndmsRoutingProfiles } from '../domain/ndmsPolicy'
import { hasDirectSource, type DirectSourceKey } from '../domain/directSources'
import {
  clientOverridesPolicy, clientRoutingView, clientTargetOverride, displayedClientTarget,
  participationPolicy, policyNetwork, resetClientOverride, routingPolicy,
  selectedRouting, setManualNetworkMode, type RoutingMode,
} from '../domain/clientRouting'
import NdmsPolicyPanel from '../components/NdmsPolicyPanel.vue'
import ClientsToolbar from '../components/clients/ClientsToolbar.vue'
import ClientsTableHeader from '../components/clients/ClientsTableHeader.vue'
import ClientNetworkSection from '../components/clients/ClientNetworkSection.vue'
import ClientRow from '../components/clients/ClientRow.vue'
import { useClientResources } from '../components/clients/useClientResources'
import type {
  ClientPolicyRow, ClientRowData, ClientSection, ColumnTitles, ConnectionChoice, DetectedLAN, NetworkMode,
} from '../components/clients/types'

const dialog = useDialog()
const { t, locale } = useI18n()
const orderKey = 'keenproxy-client-order'
const order = ref<ClientOrder>('')
try { order.value = clientOrder(localStorage.getItem(orderKey)) } catch { /* Storage is optional. */ }
watch(order, value => {
  try { localStorage.setItem(orderKey, value) } catch { /* Retain the session preference. */ }
})
const titles = computed<ColumnTitles>(() => ({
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

function startEdit(row: HTMLElement, key: string, section: ClientSection) {
  if (editing.value?.row === row) return
  editing.value = {
    key, section: section.key, net: section.net, renderKey: section.renderKey, row,
    sectionOrder: new Map(sections.value.map((sec, i) => [sec.net ?? sec.key, i])),
    rowOrder: new Map(section.rows.map((r, i) => [r.key, i])),
  }
}

function finishEdit(row: HTMLElement, relatedTarget: Node | null) {
  const active = editing.value?.row
  if (active === row && !active.contains(relatedTarget)) editing.value = undefined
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

const {
  openSources, sourceAddresses, sourcesLoading, sourcesFailed, loadDirectSources, toggleDirectSources,
  inventory, inventoryLoading, inventoryFailed, discoveredSubnets, inventoryReady, manualOverride, canEditManually,
  ndms, ndmsLoading, loadNdmsAndDevices, refresh,
} = useClientResources()

function setNetworkSource(network: Network, key: DirectSourceKey, value: string) {
  if (value) network[key] = value
  else delete network[key]
}

function knownTarget(target?: string): string | undefined {
  return target && target !== 'block' && (target === 'direct' || tunnelIDs.value.has(target)) ? target : undefined
}

function connectionChoices(current?: string): ConnectionChoice[] {
  const choices = [...selectableConnections(current), ...selectableSubscriptions(current)]
  if (current && !choices.some(choice => choice.value === current)) {
    choices.unshift({ value: current, label: targetLabel(current) })
  }
  return choices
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
})

// Every record can resolve a configured row, but only observed ones feed
// discovery: an offline synthesized record must not invent an address.
const deviceRecords = computed(() => deviceIndex(store.state.devices))
const observed = computed(() => observedDevices(store.state.devices))
const discoveryContext = computed(() => ({
  inventory: inventory.value,
  onlineIPs: new Map(observed.value.map(device => [normalizeMAC(device.mac), device.ip])),
  bindingUnresolved: new Set(observed.value.filter(device => device.binding_unresolved).map(device => normalizeMAC(device.mac))),
}))

const detected = computed<DetectedLAN[]>(() => !cfg.value ? [] : discoveredSubnets.value.map((subnet) => ({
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

function setDetectedMode(entry: DetectedLAN, mode?: Mode) {
  if (!inventoryReady.value) return
  setDiscoveredLANMode(cfg.value, entry.subnet, routerInterfaceName(entry.subnet.devices[0]), mode, discoveryContext.value)
}

function setManualMode(sec: ClientSection, mode: NetworkMode) {
  const subnet = sec.detected && { name: sec.detected.label, cidr: sec.detected.subnet.cidr }
  setManualNetworkMode(cfg.value.networks!, sec.net, mode, subnet)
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

function createSection(key: string, net?: Network, discovered?: DetectedLAN): ClientSection {
  return { key, renderKey: key, net, detected: discovered, invalidCIDR: !!net && !isLANNetworkCIDR(net.cidr), rows: [], total: 0, inherited: 0 }
}

// Merge configured and ARP-discovered devices, deduplicating by MAC.
const rows = computed<ClientRowData[]>(() => {
  const out: ClientRowData[] = []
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

function rowName(r: ClientRowData) {
  return deviceDisplayName(r.client, r.device, r.ip, r.mac)
}

function connectionText(r: ClientPolicyRow) {
  const target = displayedClientTarget(r.effective)
  if (target) return targetLabel(target)
  return r.effective.mode === 'split' ? t('clients.byRuleGroups') : t('clients.directNoTunnel')
}

const sections = computed(() => {
  const nets = cfg.value.networks!
  const detectedRows = detected.value.map(entry => createSection(entry.key, entry.network, entry))
  const byNetwork = new Map<Network, ClientSection>()
  for (const sec of detectedRows) {
    if (sec.net) byNetwork.set(sec.net, sec)
  }
  const manual = nets.flatMap(net => {
    if (byNetwork.has(net)) return []
    const sec = createSection(networkKey(net), net)
    byNetwork.set(net, sec)
    return [sec]
  })
  const other = createSection('_other')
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
      const position = (r: ClientPolicyRow) => pin.rowOrder.get(r.key) ?? Number.MAX_SAFE_INTEGER
      sec.rows.sort((a, b) => position(a) - position(b))
    }
  }
  const visible = other.rows.length ? list : list.slice(0, -1)
  if (pin?.net && pinnedSection) {
    // A keyed fragment can still lose focus if the renderer moves it. Preserve
    // the existing section order only while this configured row is being edited.
    const position = (sec: ClientSection) => pin.sectionOrder.get(sec.net ?? sec.key) ?? Number.MAX_SAFE_INTEGER
    return visible.sort((a, b) => position(a) - position(b))
  }
  return visible
})

function manuallyEditing(sec: ClientSection) {
  return !!sec.detected && manualLANEdits.has(sec.key)
}

function resetClientRouting(r: ClientPolicyRow) {
  const clients = cfg.value.clients!
  const editorOnly = !!r.client && isEditorOnlyClient(r.client)
  resetClientOverride(clients, r.client, editorOnly)
  if (editorOnly && r.client && !clients.includes(r.client)) discoveredClientKeys.set(r.mac, r.key)
}

// Create a draft override only when a discovered device is edited.
function ensureClient(r: ClientRowData): Client {
  if (r.client) return r.client
  const c: Client = { name: '', mac: r.mac }
  // Keep the row and its open editor stable on the first discovered-device edit.
  clientKeys.set(c, r.key)
  discoveredClientKeys.delete(r.mac)
  markEditorOnlyClient(c)
  cfg.value.clients!.push(c)
  return c
}

function setClientSource(r: ClientPolicyRow, key: DirectSourceKey, value: string) {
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

function setClientName(r: ClientRowData, name: string) {
  if (!r.client) return
  r.client.name = name
  markConfiguredClient(r.client)
}

function setClientMac(r: ClientRowData, mac: string) {
  if (!r.client) return
  r.client.mac = mac
  markConfiguredClient(r.client)
}

function setParticipation(r: ClientPolicyRow, on: boolean) {
  const next = participationPolicy({ mode: r.policy.mode, target: r.policy.editableTarget }, on, knownTarget)
  if (next) Object.assign(ensureClient(r), next)
}

function setClientRouting(r: ClientPolicyRow, mode: RoutingMode, target = r.policy.editableTarget || firstConnection.value) {
  const currentRoute = selectedRouting({ mode: r.effective.mode, target: r.effective.editableTarget })
  if (mode === currentRoute && (mode === 'split' || target === r.policy.editableTarget)) return
  const next = routingPolicy(mode, r.policy.mode !== 'off', knownTarget(target))
  if (next) Object.assign(ensureClient(r), next)
}

// A connection choice changes only the target; the mode stays inherited or explicit.
function setClientTarget(r: ClientPolicyRow, target: string) {
  if (target === r.effective.editableTarget) return
  const next = clientTargetOverride(target, knownTarget)
  if (next) Object.assign(ensureClient(r), next)
}

function removeClient(r: ClientPolicyRow) {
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

function deleteNetwork(net?: Network) {
  if (!net) return
  const index = cfg.value.networks!.indexOf(net)
  if (index >= 0) cfg.value.networks!.splice(index, 1)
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
</script>

<template>
  <div>
    <div class="page-head">
      <div>
        <h1><Users :size="24" class="title-icon" /> {{ t('nav.clients') }}</h1>
        <p>{{ t('clients.intro') }}</p>
      </div>
    </div>

    <ClientsToolbar
      v-model:search="q"
      v-model:order="order"
      :titles="titles"
      :inventory="inventory"
      :inventory-loading="inventoryLoading"
      :inventory-failed="inventoryFailed"
      :inventory-ready="inventoryReady"
      :manual-override="manualOverride"
      :has-detected="detected.length > 0"
      :has-detected-configured="sections.some(sec => !!(sec.net && sec.detected))"
      @add-client="addClient"
      @add-network="addNetwork"
      @add-network-manually="addNetworkManually"
      @refresh="refresh"
      @enable-manual-override="manualOverride = true"
    />

    <NdmsPolicyPanel :status="ndms" :loading="ndmsLoading" @refresh="loadNdmsAndDevices" />

    <div ref="clientTable" class="table">
      <ClientsTableHeader :order="order" :titles="titles" @cycle="cycle" />

      <ClientNetworkSection
        v-for="sec in sections"
        :key="sec.renderKey"
        :section="sec"
        :closed="!!closed[sec.key]"
        :sources-open="openSources === sec.key"
        :source-addresses="sourceAddresses"
        :sources-loading="sourcesLoading"
        :sources-failed="sourcesFailed"
        :inventory-ready="inventoryReady"
        :can-edit-manually="canEditManually"
        :manually-editing="manuallyEditing(sec)"
        :first-connection="firstConnection"
        :known-target="knownTarget"
        :connection-choices="connectionChoices"
        @toggle-closed="closed[sec.key] = !closed[sec.key]"
        @toggle-sources="toggleDirectSources(sec.key)"
        @refresh-sources="loadDirectSources"
        @update-name="name => { if (sec.net) sec.net.name = name }"
        @update-cidr="cidr => { if (sec.net) sec.net.cidr = cidr }"
        @update-routing="next => { if (sec.net) Object.assign(sec.net, next) }"
        @set-detected-mode="mode => { if (sec.detected) setDetectedMode(sec.detected, mode) }"
        @set-manual-mode="mode => setManualMode(sec, mode)"
        @set-source="(key, value) => { if (sec.net) setNetworkSource(sec.net, key, value) }"
        @delete-network="deleteNetwork(sec.net)"
        @enable-manual-edit="manualLANEdits.add(sec.key)"
      >
        <ClientRow
          v-for="r in sec.rows"
          :key="r.key"
          :row="r"
          :section-closed="!!closed[sec.key]"
          :sources-open="openSources === r.key"
          :source-addresses="sourceAddresses"
          :sources-loading="sourcesLoading"
          :sources-failed="sourcesFailed"
          :has-ndms-profiles="hasNdmsProfiles"
          :first-connection="firstConnection"
          :known-target="knownTarget"
          :connection-choices="connectionChoices"
          @start-edit="rowEl => startEdit(rowEl, r.key, sec)"
          @finish-edit="(rowEl, relatedTarget) => finishEdit(rowEl, relatedTarget)"
          @update-name="name => setClientName(r, name)"
          @update-mac="mac => setClientMac(r, mac)"
          @set-target="target => setClientTarget(r, target)"
          @set-routing="mode => setClientRouting(r, mode)"
          @set-participation="on => setParticipation(r, on)"
          @reset-routing="resetClientRouting(r)"
          @remove="removeClient(r)"
          @toggle-sources="toggleDirectSources(r.key)"
          @set-source="(key, value) => setClientSource(r, key, value)"
          @refresh-sources="loadDirectSources"
        />
      </ClientNetworkSection>
    </div>
    <p class="hint">{{ t('clients.hint') }}</p>
  </div>
</template>

<style scoped>
.title-icon {
  color: #60a5fa;
}
.table {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 10px;
  overflow: hidden;
  font-size: 13px;
}
.hint {
  font-size: 12px;
  color: var(--muted);
  margin-top: 12px;
}
</style>
