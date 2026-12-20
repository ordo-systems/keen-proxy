<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { NButton, NCheckbox, NSelect } from 'naive-ui'
import { groupKey } from '../domain/groups'
import { store, targetLabel } from '../composables/store'
import {
  ndmsGroupSelectable, ndmsNotices, ndmsPanelVisible, ndmsPolicyMissing, ndmsProfileParticipates,
  ndmsRoutingProfiles, ndmsSelectable, removeNdmsProfile, setNdmsProfileGroups, setNdmsProfileScope,
} from '../domain/ndmsPolicy'
import type { NdmsPolicyStatus } from '../types'

// NDMS synchronization is opt-in and read-only. The panel edits the shared
// draft, so the global Apply/Discard buttons control when it takes effect.
const props = defineProps<{ status?: NdmsPolicyStatus; loading: boolean }>()
const emit = defineEmits<{ refresh: [] }>()
const { t } = useI18n()
const cfg = computed(() => store.state.config)
const profiles = computed(() => cfg.value ? ndmsRoutingProfiles(cfg.value) : [])
const visible = computed(() => ndmsPanelVisible(props.status, profiles.value.length > 0))
const selectable = computed(() => ndmsSelectable(props.status))
const notices = computed(() => ndmsNotices(props.status, profiles.value.length > 0))
const catalog = computed(() => new Map(props.status?.policies.map(policy => [policy.id, policy])))
const addOptions = computed(() => {
  if (!selectable.value) return []
  const selected = new Set(profiles.value.map(profile => profile.id))
  return Array.from(catalog.value.values())
    .filter(policy => !selected.has(policy.id))
    .map(policy => ({ value: policy.id, label: policy.name || t('clients.ndms.unnamed') }))
})
const groupOptions = computed(() => (cfg.value?.groups ?? [])
  .filter(ndmsGroupSelectable)
  .map(group => {
    const name = `${group.name} · ${targetLabel(group.target)}`
    return {
      value: groupKey(group),
      label: group.disabled ? t('groups.disabledChoice', { name }) : name,
      group,
    }
  }))
const rows = computed(() => profiles.value.map(profile => {
  const policy = catalog.value.get(profile.id)
  return {
    profile,
    name: policy ? (policy.name || t('clients.ndms.unnamed')) : t('clients.ndms.unknown'),
    missing: ndmsPolicyMissing(props.status, profile.id),
    editable: selectable.value && !!policy,
    selectedGroups: groupOptions.value.filter(({ group }) => group.ndms_profiles?.includes(profile.id))
      .map(option => option.value),
    participates: !!cfg.value && ndmsProfileParticipates(cfg.value, profile),
  }
}))

function changeScope(id: string, allGroups: boolean) {
  if (cfg.value) setNdmsProfileScope(cfg.value, id, allGroups)
}

function changeGroups(id: string, keys: string[]) {
  if (!cfg.value) return
  const selected = new Set(keys)
  setNdmsProfileGroups(cfg.value, id, new Set(
    groupOptions.value.filter(option => selected.has(option.value)).map(option => option.group),
  ))
}

function remove(id: string) {
  if (cfg.value) removeNdmsProfile(cfg.value, id)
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
    <NCheckbox
      v-if="cfg && profiles.length"
      :checked="!!cfg.ndms_inherit_unassigned"
      :disabled="loading"
      @update:checked="cfg.ndms_inherit_unassigned = $event || undefined"
    >
      {{ t('clients.ndms.inheritUnassigned') }}
    </NCheckbox>
    <div v-for="(row, index) in rows" :key="row.profile.id" class="ndms-row">
      <div class="ndms-profile">
        <strong>{{ row.name }}</strong>
        <small v-if="row.missing" class="warn">{{ t('clients.ndms.notices.policy_missing') }}</small>
        <small v-else-if="row.editable && !row.participates" class="muted">{{ t('clients.ndms.noGroups') }}</small>
      </div>
      <div class="ndms-field">
        <label :for="`ndms-scope-${index}`">{{ t('clients.ndms.scope') }}</label>
        <select
          :id="`ndms-scope-${index}`"
          class="ndms-scope"
          :value="row.profile.all_groups ? 'all' : 'selected'"
          :aria-label="t('clients.ndms.scopeFor', { name: row.name })"
          :disabled="loading || !row.editable"
          @change="changeScope(row.profile.id, ($event.target as HTMLSelectElement).value === 'all')"
        >
          <option value="all">{{ t('clients.ndms.allGroups') }}</option>
          <option value="selected">{{ t('clients.ndms.selectedGroups') }}</option>
        </select>
      </div>
      <div v-if="!row.profile.all_groups" class="ndms-field ndms-groups">
        <label :for="`ndms-groups-${index}`">{{ t('clients.ndms.groups') }}</label>
        <NSelect
          size="small"
          multiple
          filterable
          :value="row.selectedGroups"
          :options="groupOptions"
          :input-props="{ id: `ndms-groups-${index}`, 'aria-label': t('clients.ndms.groupsFor', { name: row.name }) }"
          :placeholder="t('clients.ndms.pickGroups')"
          :disabled="loading || !row.editable"
          @update:value="(keys: string[]) => changeGroups(row.profile.id, keys)"
        />
      </div>
      <NButton size="small" quaternary type="error" :aria-label="t('clients.ndms.removeFor', { name: row.name })" @click="remove(row.profile.id)">
        {{ t('clients.ndms.remove') }}
      </NButton>
    </div>
    <div v-if="addOptions.length" class="ndms-field ndms-add">
      <label for="ndms-add-profile">{{ t('clients.ndms.add') }}</label>
      <NSelect
        :value="null"
        :options="addOptions"
        :input-props="{ id: 'ndms-add-profile' }"
        :placeholder="t('clients.ndms.pickProfile')"
        :disabled="!cfg || loading"
        size="small"
        filterable
        @update:value="(id: string) => changeScope(id, true)"
      />
    </div>
    <ul v-if="notices.length" class="ndms-notices" aria-live="polite">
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
  align-items: flex-start;
  gap: 8px 12px;
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--line);
}
.ndms-profile,
.ndms-field {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 4px;
  flex: 1 1 160px;
  min-width: 0;
  overflow-wrap: anywhere;
}
.ndms-profile strong {
  font-size: 13px;
}
.ndms-field > label {
  font-size: 12px;
  color: var(--muted);
}
.ndms-scope {
  appearance: none;
  width: 100%;
  min-height: 28px;
  padding: 2px 24px 2px 6px;
  border: 1px solid var(--line);
  border-radius: 4px;
  background:
    linear-gradient(45deg, transparent 50%, var(--muted) 50%) right 11px center / 4px 4px no-repeat,
    linear-gradient(135deg, var(--muted) 50%, transparent 50%) right 7px center / 4px 4px no-repeat,
    var(--card);
  color: inherit;
  font: inherit;
  font-size: 13px;
}
.ndms-scope:focus-visible {
  outline: 2px solid currentColor;
  outline-offset: 2px;
}
.ndms-scope:disabled {
  opacity: 0.7;
}
.ndms-groups {
  flex: 2 1 240px;
}
.ndms-row > :last-child {
  align-self: flex-end;
}
.ndms-add {
  max-width: 320px;
  margin-top: 12px;
}
.ndms-notices {
  margin: 10px 0 0;
  padding-left: 18px;
  font-size: 12px;
  color: var(--muted);
}
.ndms-panel .warn {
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
</style>