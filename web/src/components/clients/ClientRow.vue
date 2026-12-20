<script setup lang="ts">
import { computed } from 'vue'
import { NButton, NInput, NSwitch } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { ChevronDown, Trash2 } from '@lucide/vue'
import { targetLabel } from '../../composables/store'
import type { DirectSourceAddress } from '../../types'
import { deviceDisplayName } from '../../domain/deviceNames'
import { deviceOnline } from '../../domain/deviceIndex'
import { isLANClientIP } from '../../domain/lanDiscovery'
import { hasDirectSource, type DirectSourceKey } from '../../domain/directSources'
import {
  canResetClientOverride, clientOverridesPolicy, displayedClientTarget,
  participationPolicy, selectedRouting, type RoutingMode,
} from '../../domain/clientRouting'
import DirectSourceFields from '../DirectSourceFields.vue'
import type { ClientPolicyRow, ConnectionChoice } from './types'

const props = defineProps<{
  row: ClientPolicyRow
  sectionClosed: boolean
  sourcesOpen: boolean
  sourceAddresses?: DirectSourceAddress[]
  sourcesLoading: boolean
  sourcesFailed: boolean
  hasNdmsProfiles: boolean
  firstConnection?: string
  knownTarget: (target?: string) => string | undefined
  connectionChoices: (current?: string) => ConnectionChoice[]
}>()

const emit = defineEmits<{
  startEdit: [rowEl: HTMLElement]
  finishEdit: [rowEl: HTMLElement, relatedTarget: Node | null]
  updateName: [name: string]
  updateMac: [mac: string]
  setTarget: [target: string]
  setRouting: [mode: RoutingMode]
  setParticipation: [on: boolean]
  resetRouting: []
  remove: []
  toggleSources: []
  setSource: [key: DirectSourceKey, value: string]
  refreshSources: []
}>()

const { t } = useI18n()

const rowName = computed(() => deviceDisplayName(props.row.client, props.row.device, props.row.ip, props.row.mac))

// Row controls show the effective policy; a suppressed override is called out separately.
const clientRoute = computed(() => selectedRouting({
  mode: props.row.effective.mode,
  target: props.row.effective.editableTarget,
}))

const connectionText = computed(() => {
  const target = displayedClientTarget(props.row.effective)
  if (target) return targetLabel(target)
  return props.row.effective.mode === 'split' ? t('clients.byRuleGroups') : t('clients.directNoTunnel')
})

const clientParticipationDisabled = computed(() => {
  // Enabling a suppressed positive override cannot take effect.
  if (props.row.suppressed) return props.row.effective.mode === 'off'
  return props.row.policy.mode === 'off' && !participationPolicy(
    { mode: props.row.policy.mode, target: props.row.policy.editableTarget },
    true,
    props.knownTarget,
  )
})

const canChooseFull = computed(() => (
  !!props.knownTarget(props.row.policy.editableTarget) ||
  (!props.row.policy.editableTarget && !!props.firstConnection)
))

const suppressionNote = computed(() => (
  props.row.bindingUnresolved
    ? t('clients.bindingUnresolvedInactive')
    : t('clients.addressConflictInactive', { ip: props.row.ip || '—' })
))

const suppressionFallback = computed(() => {
  if (props.row.bindingUnresolved) return t('clients.bindingUnresolvedNetwork')
  return props.row.network
    ? t('clients.addressConflictNetwork', { mode: modeText(props.row.effective.mode) })
    : t('clients.addressConflictNoNetwork')
})

// With NDMS synchronization configured, removing an override may hand the
// device to the NDMS policy or to its network, depending on NDMS membership.
const resetRoutingLabel = computed(() => t(props.hasNdmsProfiles ? 'clients.resetRoutingAuto' : 'clients.resetRouting'))

const sourcePanelID = computed(() => `direct-source-${props.row.key}`)

function modeText(m: string) {
  return m === 'full' ? t('clients.mFull') : m === 'split' ? t('clients.mSplit') : t('clients.mOff')
}

function onFocusIn(event: FocusEvent) {
  emit('startEdit', event.currentTarget as HTMLElement)
}

function onFocusOut(event: FocusEvent) {
  emit('finishEdit', event.currentTarget as HTMLElement, event.relatedTarget as Node | null)
}
</script>

<template>
  <div class="trow" @focusin="onFocusIn" @focusout="onFocusOut">
    <span class="name">
      <i :class="['dot', deviceOnline(row.device) ? 'on' : 'off']" :title="deviceOnline(row.device) ? t('clients.online') : t('clients.offline')" />
      <span class="device-identity">
        <NInput
          v-if="row.client"
          :value="row.client.name"
          size="tiny"
          :placeholder="deviceDisplayName(undefined, row.device, row.ip, row.mac)"
          :input-props="{ 'aria-label': t('clients.thName') }"
          @update:value="(name: string) => emit('updateName', name)"
        />
        <span v-else>{{ rowName }}</span>
        <small v-if="row.device?.router_label && row.client?.name" class="muted">{{ t('clients.routerLabel', { name: row.device.router_label }) }}</small>
        <small v-if="row.device?.hostname && (row.client?.name || row.device.router_label)" class="muted">{{ t('clients.discoveredName', { name: row.device.hostname, source: row.device.hostname_source === 'dhcp' ? 'DHCP' : 'DNS' }) }}</small>
        <span v-if="row.effective.source === 'mixed'" class="muted">
          {{ t(row.effective.mode === 'full' ? 'clients.inheritedModeOwnConnection' : 'clients.inheritedModeUnusedConnection') }}
        </span>
        <span v-else-if="row.effective.source === 'none' && !row.bindingUnresolved" class="muted">
          {{ t(row.detectedLAN ? 'clients.unconfiguredNetwork' : 'clients.noMatchingNetwork') }}
        </span>
        <span v-else-if="row.bindingUnresolved && !row.suppressed" class="muted">{{ t('clients.bindingUnresolvedHint') }}</span>
        <small v-if="row.effective.source === 'ndms'" class="muted">{{ t('clients.ndmsSourceUnnamed') }}</small>
        <small v-else-if="row.effective.source === 'network'" class="muted">{{ t('clients.inheritsNetwork') }}</small>
        <small v-else-if="row.effective.source === 'own'" class="muted">{{ t('clients.clientOverride') }}</small>
        <small v-if="hasNdmsProfiles && !row.suppressed && clientOverridesPolicy(row.client)" class="muted">
          {{ t('clients.ndmsManualWins') }}
        </small>
        <small v-if="row.suppressed" class="conflict-note">
          {{ suppressionNote }}
          {{ suppressionFallback }}
        </small>
        <NButton
          v-if="canResetClientOverride(row.client, row.network, row.suppressed, hasNdmsProfiles)"
          class="reset-routing"
          text
          size="small"
          type="info"
          :aria-label="t('clients.resetRoutingFor', { name: rowName })"
          @click="emit('resetRouting')"
        >{{ resetRoutingLabel }}</NButton>
        <button
          type="button"
          class="source-trigger"
          :aria-label="t('directSources.openFor', { name: rowName })"
          :aria-expanded="sourcesOpen"
          :aria-controls="sourcesOpen ? sourcePanelID : undefined"
          @click="emit('toggleSources')"
        >
          <ChevronDown :size="14" aria-hidden="true" />
          {{ t('directSources.title') }}
          <span v-if="hasDirectSource(row.client)" class="source-set" aria-hidden="true" />
        </button>
      </span>
    </span>
    <span class="row-field">
      <small class="m-label muted">{{ t('clients.thIP') }}</small>
      <span><span class="chip mono">{{ row.ip || '—' }}</span></span>
      <small v-if="!isLANClientIP(row.client?.ip)" class="source-error">{{ t('clients.invalidStaticIPv4') }}</small>
    </span>
    <span class="row-field">
      <small class="m-label muted">{{ t('clients.thMAC') }}</small>
      <NInput
        v-if="row.client"
        :value="row.client.mac"
        size="tiny"
        class="mono"
        placeholder="aa:bb:cc:dd:ee:ff"
        :input-props="{ 'aria-label': t('clients.thMAC') }"
        @update:value="(mac: string) => emit('updateMac', mac)"
      />
      <span v-else class="chip mono">{{ row.mac }}</span>
    </span>
    <span class="row-field">
      <small class="m-label muted">{{ t('groups.colTarget') }}</small>
      <select
        v-if="clientRoute === 'full'"
        class="route-select"
        :aria-label="t('clients.connectionFor', { name: rowName })"
        :value="row.effective.editableTarget || ''"
        :disabled="row.suppressed"
        @change="emit('setTarget', ($event.target as HTMLSelectElement).value)"
      >
        <option value="" disabled>{{ t('clients.directNoTunnel') }}</option>
        <option v-for="choice in connectionChoices(row.effective.editableTarget)" :key="choice.value" :value="choice.value">{{ choice.label }}</option>
      </select>
      <span v-else class="conn-text">
        {{ connectionText }}
      </span>
    </span>
    <span class="row-field">
      <small class="m-label muted">{{ t('clients.routingMode') }}</small>
      <select
        class="route-select"
        :aria-label="t('clients.routingModeFor', { name: rowName })"
        :value="clientRoute"
        :disabled="row.suppressed"
        @change="emit('setRouting', ($event.target as HTMLSelectElement).value as RoutingMode)"
      >
        <option value="split">{{ t('mode.split') }}</option>
        <option value="full" :disabled="!canChooseFull">{{ t('mode.full') }}</option>
      </select>
    </span>
    <div class="c part">
      <NSwitch
        size="medium"
        :aria-label="t('clients.clientParticipation', { name: rowName })"
        :value="row.effective.mode !== 'off'"
        :disabled="clientParticipationDisabled"
        :aria-disabled="clientParticipationDisabled"
        @update:value="(v: boolean) => emit('setParticipation', v)"
      />
      <small :class="row.effective.mode !== 'off' ? 'ok' : 'muted'">{{ row.effective.mode !== 'off' ? t('clients.participates') : t('mode.off') }}</small>
    </div>
    <span class="r">
      <NButton v-if="row.client" size="tiny" quaternary type="error" :aria-label="t('clients.removeAria')" @click="emit('remove')">
        <template #icon><Trash2 :size="14" /></template>
      </NButton>
    </span>
    <DirectSourceFields
      v-if="sourcesOpen && !sectionClosed"
      :id="sourcePanelID"
      class="client-sources"
      scope="client"
      :settings="row.client"
      :network="row.network"
      :addresses="sourceAddresses"
      :loading="sourcesLoading"
      :failed="sourcesFailed"
      :off="row.effective.mode === 'off'"
      :unresolved="!row.ip || (!row.client?.ip && (row.bindingUnresolved || row.device?.address_conflict))"
      @change="(key, value) => emit('setSource', key, value)"
      @refresh="emit('refreshSources')"
    />
  </div>
</template>

<style scoped>
.device-identity { display: flex; flex-direction: column; min-width: 0; gap: 3px; overflow-wrap: anywhere; }
.device-identity small { overflow-wrap: anywhere; }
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
.client-sources { grid-column: 1 / -1; }
.trow {
  display: grid;
  grid-template-columns: minmax(0, 2.3fr) minmax(0, 1.1fr) minmax(0, 1.35fr) minmax(0, 1.5fr) minmax(0, 1.35fr) minmax(0, 1.1fr) 56px;
  gap: 12px;
  align-items: center;
  padding: 8px 14px;
  border-bottom: 1px solid var(--line);
}
.trow:hover {
  background: rgba(148, 163, 184, 0.05);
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
.route-select:focus-visible {
  outline: 2px solid currentColor;
  outline-offset: -2px;
}
.row-field {
  min-width: 0;
  overflow-wrap: anywhere;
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
.ok {
  color: var(--ok);
}
.m-label {
  display: none;
}
/* Narrow screens show device rows as labeled, two-column cards. */
@media (max-width: 1000px) {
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
  .reset-routing,
  .source-trigger,
  .route-select {
    min-height: 44px;
  }
  .part :deep([role='switch']) {
    min-width: 44px;
    min-height: 44px;
    display: inline-flex;
    align-items: center;
  }
}
</style>
