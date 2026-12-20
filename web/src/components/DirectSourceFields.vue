<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { directSourceField, directSourceKeys, type DirectSourceKey } from '../domain/directSources'
import type { DirectSourceAddress, DirectSourceSettings } from '../types'

const props = defineProps<{
  id: string
  scope: 'network' | 'client'
  settings?: DirectSourceSettings
  network?: DirectSourceSettings
  addresses?: DirectSourceAddress[]
  loading: boolean
  failed: boolean
  off: boolean
  unresolved?: boolean
}>()
const emit = defineEmits<{
  change: [key: DirectSourceKey, value: string]
  refresh: []
}>()
const { t } = useI18n()
const fields = computed(() => directSourceKeys.map(key => ({
  key,
  family: key === 'direct_source_ipv4' ? 'IPv4' : 'IPv6',
  ...directSourceField(key, props.settings, props.network, props.addresses),
})))
</script>

<template>
  <fieldset :id="id" class="direct-source">
    <legend>{{ t('directSources.title') }}</legend>
    <p class="source-hint">{{ t('directSources.intro') }} {{ t('ui.afterApply') }}</p>
    <p v-if="unresolved" class="source-note" role="status">{{ t('directSources.unresolved') }}</p>
    <p v-else-if="off" class="source-note">{{ t(scope === 'network' ? 'directSources.networkOff' : 'directSources.clientOff') }}</p>

    <div class="source-grid">
      <div v-for="field in fields" :key="field.key" class="source-field">
        <label :for="`${id}-${field.family}`">{{ t('directSources.family', { family: field.family }) }}</label>
        <select
          :id="`${id}-${field.family}`"
          :value="scope === 'network' && field.selected === 'system' ? '' : field.selected"
          :aria-describedby="`${id}-${field.family}-status`"
          :aria-invalid="field.status === 'invalid' || field.status === 'missing' || undefined"
          @change="emit('change', field.key, ($event.target as HTMLSelectElement).value)"
        >
          <option value="">{{ t(scope === 'network' ? 'directSources.system' : 'directSources.inherit') }}</option>
          <option v-if="scope === 'client'" value="system">{{ t('directSources.system') }}</option>
          <option v-if="field.selected && field.selected !== 'system' && !field.options.some(row => row.address === field.selected)" :value="field.selected">
            {{ field.selected }}
          </option>
          <option v-for="row in field.options" :key="row.address" :value="row.address">
            {{ row.address }} ({{ row.interface }})
          </option>
        </select>
        <div :id="`${id}-${field.family}-status`" class="source-status" aria-live="polite">
          <span>
            {{ t(unresolved || off ? 'directSources.configured' : 'directSources.effective') }}
            <b v-if="field.effective === 'system'">{{ t('directSources.system') }}</b>
            <b v-else class="mono">{{ field.effective }}</b>
            <span v-if="field.interface" class="source-interface"> ({{ field.interface }})</span>
            <span v-if="field.inherited" class="source-inherited"> {{ t('directSources.fromNetwork') }}</span>
          </span>
          <span v-if="field.status === 'missing' || field.status === 'invalid'" :class="field.status">
            {{ t(`directSources.${field.status}`) }}
          </span>
          <span v-else-if="field.status === 'unknown'">{{ t('directSources.notVerified') }}</span>
          <span v-else-if="!field.options.length && addresses && field.status === 'system'">
            {{ t('directSources.noAddresses', { family: field.family }) }}
          </span>
        </div>
      </div>
    </div>
    <div class="source-foot">
      <span class="source-hint">{{ t('directSources.ipv6Hint') }}</span>
      <span v-if="loading" role="status">{{ t('directSources.loading') }}</span>
      <span v-else-if="failed" role="status" class="missing">{{ t('directSources.failed') }}</span>
      <button type="button" class="source-retry" :aria-disabled="loading || undefined" @click="emit('refresh')">
        {{ t('directSources.refresh') }}
      </button>
    </div>
  </fieldset>
</template>

<style scoped>
.direct-source {
  min-inline-size: 0;
  margin: 0;
  padding: 10px 14px 12px;
  border: 1px solid var(--line);
  border-radius: 8px;
}
.direct-source legend { padding-inline: 5px; font-weight: 650; }
.source-hint { color: var(--muted); line-height: 1.45; }
p.source-hint, .source-note { margin: 0 0 10px; }
.source-note {
  border-inline-start: 2px solid var(--line);
  padding-inline-start: 8px;
  color: var(--muted);
}
.source-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px 20px;
}
.source-field { display: grid; align-content: start; gap: 5px; min-width: 0; }
.source-field label { font-weight: 600; }
.source-field select {
  width: 100%;
  min-width: 0;
  min-height: 40px;
  padding-inline: 8px;
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 5px;
  color: var(--text);
  color-scheme: dark;
  font: inherit;
}
:global([data-theme='light']) .source-field select { color-scheme: light; }
.source-field select[aria-invalid='true'] { border-color: var(--warn); }
.source-field select:focus-visible, .source-retry:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.source-status {
  display: grid;
  gap: 3px;
  font-size: 12px;
  color: var(--muted);
  overflow-wrap: anywhere;
}
.source-status b { color: var(--text); }
.source-interface + .source-inherited { margin-inline-start: 0.35em; }
.invalid { color: var(--bad); }
.missing { color: var(--warn); }
.source-foot {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 10px;
  margin-top: 10px;
  font-size: 12px;
}
.source-retry {
  padding: 0 4px;
  min-height: 32px;
  border: 0;
  background: transparent;
  color: var(--accent);
  cursor: pointer;
  font: inherit;
  text-decoration: underline;
}
.source-retry[aria-disabled='true'] { opacity: 0.65; cursor: wait; }
@media (max-width: 560px) {
  .source-grid { grid-template-columns: 1fr; }
  .source-field select, .source-retry { min-height: 44px; }
}
</style>
