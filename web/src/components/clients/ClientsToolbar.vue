<script setup lang="ts">
import { NButton, NInput, NTooltip } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { Plus, RefreshCw, Search, UserPlus } from '@lucide/vue'
import { clientColumns, type ClientOrder } from '../../domain/deviceNames'
import type { RouterInterface } from '../../types'
import VPNNetworkHints from '../VPNNetworkHints.vue'
import type { ColumnTitles } from './types'

defineProps<{
  search: string
  order: ClientOrder
  titles: ColumnTitles
  inventory: readonly RouterInterface[]
  inventoryLoading: boolean
  inventoryFailed: boolean
  inventoryReady: boolean
  manualOverride: boolean
  hasDetected: boolean
  hasDetectedConfigured: boolean
}>()

const emit = defineEmits<{
  'update:search': [value: string]
  'update:order': [value: ClientOrder]
  addClient: []
  addNetwork: []
  addNetworkManually: []
  refresh: []
  enableManualOverride: []
}>()

const { t } = useI18n()
</script>

<template>
  <div class="toolbar">
    <NInput
      :value="search"
      class="client-search"
      :placeholder="t('clients.search')"
      clearable
      size="small"
      @update:value="emit('update:search', $event)"
    >
      <template #prefix><Search :size="14" /></template>
    </NInput>
    <select
      :value="order"
      class="route-select client-order"
      :aria-label="t('clients.sort')"
      @change="emit('update:order', ($event.target as HTMLSelectElement).value as ClientOrder)"
    >
      <option value="">{{ t('clients.defaultOrder') }}</option>
      <template v-for="col in clientColumns" :key="col">
        <option :value="col">{{ titles[col] }} ↑</option>
        <option :value="`-${col}`">{{ titles[col] }} ↓</option>
      </template>
    </select>
    <NTooltip>
      <template #trigger>
        <NButton size="small" type="info" :aria-label="t('clients.addDevice')" @click="emit('addClient')">
          <template #icon><UserPlus :size="15" /></template>
        </NButton>
      </template>
      {{ t('clients.addDevice') }}
    </NTooltip>
    <NTooltip>
      <template #trigger>
        <NButton size="small" :aria-label="t('clients.newNetwork')" @click="emit('addNetwork')">
          <template #icon><Plus :size="15" /></template>
        </NButton>
      </template>
      {{ t('clients.newNetwork') }}
    </NTooltip>
    <NTooltip>
      <template #trigger>
        <NButton size="small" :aria-label="t('clients.refresh')" @click="emit('refresh')">
          <template #icon><RefreshCw :size="15" /></template>
        </NButton>
      </template>
      {{ t('clients.refresh') }}
    </NTooltip>
    <VPNNetworkHints :inventory="inventory" :loading="inventoryLoading" :failed="inventoryFailed" @manual="emit('addNetworkManually')" />
  </div>
  <details v-if="hasDetected" class="discovery-help">
    <summary>{{ t('clients.detectedHelp') }}</summary>
    <p>
      {{ t('clients.detectedHint') }}
      <template v-if="hasDetectedConfigured"> {{ t('clients.detectedCIDRHint') }}</template>
    </p>
  </details>
  <p v-if="inventoryFailed" class="hint" role="status">{{ t('clients.discoveryFailed') }}</p>
  <p v-else-if="!inventoryReady && !inventoryLoading" class="hint" role="status">{{ t('clients.discoveryEmpty') }}</p>
  <NButton v-if="!inventoryReady && !inventoryLoading && !manualOverride" text type="info" @click="emit('enableManualOverride')">
    {{ t('clients.editWithoutDiscovery') }}
  </NButton>
</template>

<style scoped>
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
.route-select.client-order {
  width: auto;
  max-width: 100%;
}
@media (forced-colors: active) {
  .route-select { appearance: auto; }
}
.route-select:focus-visible,
.discovery-help summary:focus-visible {
  outline: 2px solid currentColor;
  outline-offset: -2px;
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
.hint {
  font-size: 12px;
  color: var(--muted);
  margin-top: 12px;
}
@media (max-width: 1000px) {
  .route-select {
    min-height: 44px;
  }
}
</style>
