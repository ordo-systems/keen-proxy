<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { NButton } from 'naive-ui'
import { store } from '../store'
import { ndmsNotices, ndmsPanelVisible, ndmsPolicyName, ndmsSelectable } from '../ndmsPolicy'
import type { NdmsPolicyStatus } from '../types'

// NDMS synchronization is opt-in and read-only. The panel edits the shared
// draft, so the global Apply/Discard buttons control when it takes effect.
const props = defineProps<{ status?: NdmsPolicyStatus; loading: boolean }>()
const emit = defineEmits<{ refresh: [] }>()
const { t } = useI18n()
const cfg = computed(() => store.state.config)
const selected = computed(() => cfg.value?.ndms_policy ?? '')
const visible = computed(() => ndmsPanelVisible(props.status, selected.value))
const selectable = computed(() => ndmsSelectable(props.status))
const notices = computed(() => ndmsNotices(props.status, selected.value || undefined))
const selectedName = computed(() => ndmsPolicyName(props.status, selected.value))

function choose(id: string) {
  if (!cfg.value) return
  if (id) cfg.value.ndms_policy = id
  else delete cfg.value.ndms_policy
}

function remove() {
  if (cfg.value) delete cfg.value.ndms_policy
}
</script>

<template>
  <section v-if="visible" class="ndms-panel" aria-labelledby="ndms-heading">
    <header class="ndms-heading">
      <div>
        <h2 id="ndms-heading">{{ t('clients.ndms.title') }}</h2>
        <p class="muted">{{ t('clients.ndms.intro') }}</p>
      </div>
      <NButton size="small" :loading="loading" :disabled="loading" @click="emit('refresh')">
        {{ t('clients.ndms.refresh') }}
      </NButton>
    </header>
    <div class="ndms-row">
      <label v-if="selectable" class="ndms-field">
        <span>{{ t('clients.ndms.policy') }}</span>
        <select
          class="ndms-select"
          :value="selected"
          :disabled="!cfg || loading"
          :aria-describedby="notices.length ? 'ndms-status' : undefined"
          @change="choose(($event.target as HTMLSelectElement).value)"
        >
          <option value="">{{ t('clients.ndms.none') }}</option>
          <option v-for="policy in props.status!.policies" :key="policy.id" :value="policy.id">
            {{ policy.name || policy.id }}
          </option>
        </select>
      </label>
      <p v-else-if="selected" class="ndms-selected">
        {{ selectedName ? t('clients.ndms.selected', { name: selectedName }) : t('clients.ndms.selectedUnknown') }}
      </p>
      <NButton v-if="selected" size="small" quaternary type="error" @click="remove">
        {{ t('clients.ndms.remove') }}
      </NButton>
    </div>
    <ul v-if="notices.length" id="ndms-status" class="ndms-notices" aria-live="polite">
      <li v-for="notice in notices" :key="notice" :class="{ warn: notice !== 'empty' }">
        {{ t(`clients.ndms.notices.${notice}`) }}
      </li>
    </ul>
    <details class="ndms-help">
      <summary>{{ t('clients.ndms.help') }}</summary>
      <p>{{ t('clients.ndms.helpText') }}</p>
    </details>
  </section>
</template>

<style scoped>
.ndms-panel {
  padding: 14px 16px;
  margin-bottom: 16px;
  border: 1px solid var(--line);
  border-radius: 10px;
}
.ndms-heading {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 10px 20px;
}
.ndms-heading h2 {
  margin: 0 0 4px;
  font-size: 16px;
}
.ndms-heading p {
  margin: 0;
  max-width: 76ch;
  font-size: 12px;
}
.ndms-row {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 10px 12px;
  margin-top: 12px;
}
.ndms-field {
  display: grid;
  gap: 4px;
  min-width: 220px;
}
.ndms-field > span {
  font-size: 12px;
  color: var(--muted);
}
.ndms-select {
  width: 100%;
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
.ndms-select:focus-visible {
  outline: 2px solid currentColor;
  outline-offset: -2px;
}
.ndms-select:disabled {
  opacity: 0.7;
}
.ndms-selected {
  margin: 0;
  font-size: 13px;
}
.ndms-notices {
  margin: 10px 0 0;
  padding-left: 18px;
  font-size: 12px;
  color: var(--muted);
}
.ndms-notices .warn {
  color: var(--warn);
}
.ndms-help {
  margin-top: 10px;
  font-size: 12px;
  color: var(--muted);
}
.ndms-help summary {
  width: fit-content;
  cursor: pointer;
}
.ndms-help p {
  margin: 6px 0 0;
  max-width: 80ch;
}
.ndms-help summary:focus-visible {
  outline: 2px solid currentColor;
  outline-offset: 2px;
}
@media (max-width: 700px) {
  .ndms-field {
    flex: 1 1 100%;
  }
  .ndms-select {
    min-height: 44px;
  }
}
@media (forced-colors: active) {
  .ndms-select {
    appearance: auto;
  }
}
</style>