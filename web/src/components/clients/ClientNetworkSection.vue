<script lang="ts">
import { reactive } from 'vue'
import type { Network } from '../../types'
import type { RoutingMode } from '../../domain/clientRouting'

// Keep a network's next mode for this draft, without overloading its fallback target.
const rememberedNetworkModes = reactive(new WeakMap<Network, RoutingMode>())
</script>

<script setup lang="ts">
import { computed } from 'vue'
import { NButton, NInput, NSwitch } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { ChevronDown, ChevronRight, Network as NetIcon, Trash2 } from '@lucide/vue'
import type { DirectSourceAddress, Mode } from '../../types'
import { hasDirectSource, type DirectSourceKey } from '../../domain/directSources'
import {
  networkParticipationMode, networkRoutingMode, networkRoutingPolicy,
} from '../../domain/clientRouting'
import DirectSourceFields from '../DirectSourceFields.vue'
import type { ClientSection, ConnectionChoice, NetworkMode } from './types'

const props = defineProps<{
  section: ClientSection
  closed: boolean
  sourcesOpen: boolean
  sourceAddresses?: DirectSourceAddress[]
  sourcesLoading: boolean
  sourcesFailed: boolean
  inventoryReady: boolean
  canEditManually: boolean
  manuallyEditing: boolean
  firstConnection?: string
  knownTarget: (target?: string) => string | undefined
  connectionChoices: (current?: string) => ConnectionChoice[]
}>()

const emit = defineEmits<{
  toggleClosed: []
  toggleSources: []
  refreshSources: []
  updateName: [name: string]
  updateCidr: [cidr: string]
  updateRouting: [next: { mode: NetworkMode; target?: string }]
  setDetectedMode: [mode?: Mode]
  setManualMode: [mode: NetworkMode]
  setSource: [key: DirectSourceKey, value: string]
  deleteNetwork: []
  enableManualEdit: []
}>()

const { t } = useI18n()

const networkOn = computed(() => !!props.section.net && props.section.net.mode !== 'off')

const networkRoute = computed(() => networkRoutingMode(
  props.section.net,
  props.section.net && rememberedNetworkModes.get(props.section.net),
))

const enablingNetworkMode = computed(() => networkParticipationMode(
  props.section.net,
  props.section.net && rememberedNetworkModes.get(props.section.net),
  props.knownTarget,
))

const networkParticipationDisabled = computed(() => {
  const canEdit = props.section.detected ? props.inventoryReady : props.canEditManually
  return !canEdit || (!networkOn.value &&
    (!enablingNetworkMode.value || (!!props.section.detected?.blocked && !props.manuallyEditing)))
})

const networkRoutingDisabled = computed(() => (
  props.section.detected
    ? !props.inventoryReady || (!!props.section.detected.blocked && !props.manuallyEditing)
    : !props.canEditManually
))

const sourcePanelID = computed(() => `direct-source-${props.section.key}`)

const networkParticipationLabel = computed(() => t('clients.detectedParticipation', {
  name: props.section.net?.name || props.section.detected?.label || t('clients.newNetwork'),
  cidr: props.section.detected?.subnet.cidr || props.section.net?.cidr || '—',
}))

function canChooseFull(current?: string, canReplace = false) {
  return !!props.knownTarget(current) || ((!current || canReplace) && !!props.firstConnection)
}

function setNetworkParticipation(on: boolean) {
  if (networkParticipationDisabled.value) return
  const mode = on ? enablingNetworkMode.value : 'off'
  if (!mode) return
  if (!on && props.section.net) rememberedNetworkModes.set(props.section.net, networkRoute.value)
  if (props.section.detected && !props.manuallyEditing) {
    emit('setDetectedMode', mode)
  } else {
    emit('setManualMode', mode)
  }
}

function chooseNetworkMode(mode: RoutingMode) {
  if (!props.section.net || networkRoutingDisabled.value) return
  if (!networkOn.value) {
    rememberedNetworkModes.set(props.section.net, mode)
  } else {
    setNetworkRouting(mode, props.section.net.target || props.firstConnection)
  }
}

function setNetworkRouting(mode: RoutingMode, target?: string) {
  const next = networkRoutingPolicy(props.section.net, mode, networkOn.value, props.knownTarget(target))
  if (props.section.net && next && !networkRoutingDisabled.value) emit('updateRouting', next)
}

function modeText(m: string) {
  return m === 'full' ? t('clients.mFull') : m === 'split' ? t('clients.mSplit') : t('clients.mOff')
}
</script>

<template>
  <div class="section">
    <button
      type="button"
      class="toggle"
      :aria-label="t(closed ? 'clients.expandGroup' : 'clients.collapseGroup', { name: section.net?.name || section.detected?.label || t('clients.outside') })"
      :aria-expanded="!closed"
      :aria-controls="`clients-${section.key}`"
      @click="emit('toggleClosed')"
    >
      <ChevronRight v-if="closed" :size="15" aria-hidden="true" /><ChevronDown v-else :size="15" aria-hidden="true" />
    </button>
    <NetIcon :size="16" class="net-icon" />
    <template v-if="section.net">
      <NInput
        :value="section.net.name"
        size="tiny"
        class="net-name"
        :input-props="{ 'aria-label': t('clients.networkName') }"
        @update:value="emit('updateName', $event)"
      />
      <span v-if="section.detected || !canEditManually" class="chip mono">{{ section.detected?.subnet.cidr ?? (section.net.cidr || '—') }}</span>
      <div v-else class="net-field">
        <NInput
          :value="section.net.cidr"
          size="tiny"
          class="mono net-cidr"
          placeholder="192.168.1.0/24"
          :status="section.invalidCIDR ? 'error' : undefined"
          :input-props="{
            'aria-label': t('clients.networkCIDR'),
            'aria-invalid': section.invalidCIDR,
            'aria-describedby': section.invalidCIDR ? `${section.key}-cidr-error` : undefined,
          }"
          @update:value="emit('updateCidr', $event)"
        />
        <small v-if="section.invalidCIDR" :id="`${section.key}-cidr-error`" class="source-error">{{ t('clients.invalidNetworkCIDR') }}</small>
      </div>
      <span class="group-count muted">{{ t('clients.inheritanceCount', { n: section.inherited, total: section.total }) }}</span>
      <button
        type="button"
        class="source-trigger"
        :aria-label="t('directSources.openFor', { name: section.net.name || section.net.cidr })"
        :aria-expanded="sourcesOpen"
        :aria-controls="sourcesOpen ? sourcePanelID : undefined"
        @click="emit('toggleSources')"
      >
        <ChevronDown :size="14" aria-hidden="true" />
        {{ t('directSources.title') }}
        <span v-if="hasDirectSource(section.net)" class="source-set" aria-hidden="true" />
      </button>
      <span class="spacer" />
      <label v-if="section.detected || canEditManually" class="net-field">
        <small class="muted">{{ t('clients.routingMode') }}</small>
        <select
          class="route-select"
          :aria-label="t('clients.routingModeFor', { name: section.net.name })"
          :value="networkRoute"
          :disabled="networkRoutingDisabled"
          @change="chooseNetworkMode(($event.target as HTMLSelectElement).value as RoutingMode)"
        >
          <option value="split">{{ t('mode.split') }}</option>
          <option value="full" :disabled="!canChooseFull(section.net.target, !networkOn)">{{ t('mode.full') }}</option>
        </select>
        <small v-if="!networkOn && networkRoute === 'full'" class="muted">{{ t('clients.draftModeOnly') }}</small>
      </label>
      <span v-else class="muted">{{ modeText(section.net.mode) }}</span>
      <label v-if="networkRoute === 'full' && (section.detected || canEditManually)" class="net-field">
        <small class="muted">{{ t('groups.colTarget') }}</small>
        <select
          class="route-select"
          :aria-label="t('clients.connectionFor', { name: section.net.name })"
          :value="section.net.target || ''"
          :disabled="networkRoutingDisabled"
          @change="setNetworkRouting('full', ($event.target as HTMLSelectElement).value)"
        >
          <option value="" disabled>{{ t('clients.connection') }}</option>
          <option v-for="choice in connectionChoices(section.net.target)" :key="choice.value" :value="choice.value">{{ choice.label }}</option>
        </select>
      </label>
    </template>
    <template v-else-if="section.detected">
      <b>{{ section.detected.label }}</b>
      <span class="muted">({{ section.total }})</span>
      <span class="chip mono">{{ section.detected.subnet.cidr }}</span>
      <span class="spacer" />
      <span class="muted">{{ t('clients.detectedLAN') }} · {{ t('clients.unconfiguredNetwork') }}</span>
    </template>
    <template v-else>
      <b>{{ t('clients.outside') }}</b>
      <span class="muted">({{ section.total }})</span>
    </template>
    <template v-if="section.net || section.detected">
      <span v-if="section.detected && section.net" class="muted">{{ section.detected.label }}</span>
      <div class="part net-part">
        <NSwitch
          size="medium"
          :aria-label="networkParticipationLabel"
          :value="networkOn"
          :disabled="networkParticipationDisabled"
          :aria-disabled="networkParticipationDisabled"
          @update:value="(on: boolean) => setNetworkParticipation(on)"
        />
        <small :class="networkOn ? 'ok' : 'muted'">{{ networkOn ? t('clients.participates') : t('mode.off') }}</small>
      </div>
      <NButton
        v-if="section.net"
        size="small"
        quaternary
        type="error"
        :aria-label="t('clients.deleteNetworkFor', { name: section.net.name })"
        @click="emit('deleteNetwork')"
      >
        <template #icon><Trash2 :size="14" /></template>
      </NButton>
    </template>
  </div>

  <div v-if="section.net && sourcesOpen" class="network-sources">
    <DirectSourceFields
      :id="sourcePanelID"
      scope="network"
      :settings="section.net"
      :addresses="sourceAddresses"
      :loading="sourcesLoading"
      :failed="sourcesFailed"
      :off="!networkOn"
      @change="(key, value) => emit('setSource', key, value)"
      @refresh="emit('refreshSources')"
    />
  </div>

  <div v-if="section.detected && (section.detected.blocked || manuallyEditing)" class="trow empty muted">
    <template v-if="section.detected.blocked">{{ t(`clients.discoveryBlocked.${section.detected.blocked}`) }}</template>
    {{ t('clients.manualPolicyOnly') }}
    <NButton v-if="!manuallyEditing" size="small" text type="info" :disabled="!inventoryReady" @click="emit('enableManualEdit')">
      {{ t('clients.editManually') }}
    </NButton>
  </div>
  <div v-else-if="section.detected?.active && !section.detected.ingress" class="trow empty muted">
    {{ t('clients.policyMissingIngress') }}
    <NButton size="small" text type="info" :disabled="!inventoryReady" @click="emit('setDetectedMode', section.net?.mode)">
      {{ t('clients.addIngress') }}
    </NButton>
  </div>

  <div v-show="!closed" :id="`clients-${section.key}`">
    <slot />
    <div v-if="!section.rows.length" class="trow empty muted">
      {{ t('clients.noDevices') }}
    </div>
  </div>
</template>

<style scoped>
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
.toggle:focus-visible {
  outline: 2px solid currentColor;
  outline-offset: -2px;
}
.spacer {
  flex: 1;
}
.chip {
  border: 1px solid var(--line);
  border-radius: 4px;
  padding: 2px 6px;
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
.trow {
  padding: 8px 14px;
  border-bottom: 1px solid var(--line);
}
.trow:hover {
  background: rgba(148, 163, 184, 0.05);
}
.empty {
  display: block;
  font-size: 12px;
}
@media (max-width: 1000px) {
  .trow {
    padding: 10px 12px;
    border-bottom: 1px solid var(--line);
  }
  .part {
    text-align: left;
    justify-content: flex-start;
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
