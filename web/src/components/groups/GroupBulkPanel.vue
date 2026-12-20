<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { NButton, NSelect } from 'naive-ui'
import { selectableTargets, targetLabel } from '../../composables/store'
import { groupAllowsTarget, groupKey } from '../../domain/groups'
import type { Group } from '../../types'

const props = defineProps<{
  selectedGroups: Group[]
}>()

const emit = defineEmits<{
  apply: [target: string, allowedTargets: string[]]
  clear: []
}>()

const { t } = useI18n()
const newTarget = ref<string | null>(null)

const bulkTargets = computed(() =>
  selectableTargets(undefined, !props.selectedGroups.some(group => group.native_rule_sets?.length))
    .filter(({ value, disabled }) => disabled || props.selectedGroups.every(group => groupAllowsTarget(group, value))),
)
const allowedBulkTargets = computed(() =>
  bulkTargets.value.filter(choice => !choice.disabled).map(choice => choice.value),
)
const canSaveBulk = computed(() =>
  newTarget.value !== null && allowedBulkTargets.value.includes(newTarget.value),
)

watch(canSaveBulk, (canSave) => {
  if (!canSave) newTarget.value = null
})

function saveBulk() {
  if (!newTarget.value || !props.selectedGroups.length || !canSaveBulk.value) return
  emit('apply', newTarget.value, allowedBulkTargets.value)
  newTarget.value = null
}
</script>

<template>
  <aside class="bulk-panel">
    <h2>{{ t('ui.changeRoute') }}</h2>
    <p>{{ t('ui.selected', { n: selectedGroups.length }) }}</p>
    <NSelect
      v-model:value="newTarget"
      :options="bulkTargets"
      :placeholder="t('groups.colTarget')"
      :aria-label="t('groups.colTarget')"
    />
    <div class="bulk-preview">
      <div v-for="g in selectedGroups" :key="groupKey(g)" class="data-row">
        <div>
          <b>{{ g.name }}</b
          ><small
            >{{ targetLabel(g.target) }} →
            {{ newTarget ? targetLabel(newTarget) : '—' }}</small
          >
        </div>
      </div>
    </div>
    <p class="muted">{{ t('ui.unchanged') }}</p>
    <NButton
      type="primary"
      block
      :disabled="!canSaveBulk"
      @click="saveBulk"
      >{{ t('ui.saveDraft') }}</NButton
    >
    <NButton block quaternary @click="emit('clear')">{{
      t('ui.clear')
    }}</NButton>
  </aside>
</template>

<style scoped>
.bulk-panel {
  border-left: 1px solid var(--line);
  padding-left: 28px;
}
.bulk-panel h2 {
  font-size: 22px;
  margin: 10px 0;
}
.bulk-preview {
  max-height: 400px;
  overflow: auto;
}
.bulk-preview small {
  display: block;
  color: var(--muted);
  margin-top: 3px;
}
@media (max-width: 1100px) {
  .bulk-panel {
    padding-left: 18px;
  }
}
@media (max-width: 800px) {
  .bulk-panel {
    position: sticky;
    bottom: 0;
    background: var(--page);
    padding: 14px 0 0;
    border-left: 0;
    border-top: 1px solid var(--line);
    z-index: 5;
  }
  .bulk-panel h2,
  .bulk-preview,
  .bulk-panel > p {
    display: none;
  }
  .bulk-panel :deep(.n-select) {
    margin-bottom: 12px;
  }
  .bulk-panel :deep(.n-button) {
    min-height: 44px;
  }
  .bulk-panel:before {
    content: '';
    position: absolute;
    inset: 0 -18px;
    z-index: -1;
    background: var(--page);
    border-top: 1px solid var(--line);
  }
  .bulk-panel {
    padding-bottom: env(safe-area-inset-bottom);
  }
}
</style>
