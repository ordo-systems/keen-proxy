<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import type { ClientColumn, ClientOrder } from '../../domain/deviceNames'
import type { ColumnTitles } from './types'

defineProps<{
  order: ClientOrder
  titles: ColumnTitles
}>()

const emit = defineEmits<{
  cycle: [column: ClientColumn]
}>()

const { t } = useI18n()
</script>

<template>
  <div class="thead">
    <span class="sort-head">
      <button v-for="col in (['name', 'online'] as const)" :key="col" type="button" @click="emit('cycle', col)">
        {{ titles[col] }}{{ order === col ? ' ↑' : order === `-${col}` ? ' ↓' : '' }}
      </button>
    </span>
    <button v-for="col in (['ip', 'mac', 'connection'] as const)" :key="col" type="button" @click="emit('cycle', col)">
      {{ titles[col] }}{{ order === col ? ' ↑' : order === `-${col}` ? ' ↓' : '' }}
    </button>
    <span>{{ t('clients.routingMode') }}</span><span class="c">{{ t('clients.thPart') }}</span><span class="r">{{ t('clients.thActions') }}</span>
  </div>
</template>

<style scoped>
.thead {
  display: grid;
  grid-template-columns: minmax(0, 2.3fr) minmax(0, 1.1fr) minmax(0, 1.35fr) minmax(0, 1.5fr) minmax(0, 1.35fr) minmax(0, 1.1fr) 56px;
  gap: 12px;
  align-items: center;
  padding: 8px 14px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--muted);
  border-bottom: 1px solid var(--line);
}
.sort-head {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.thead button {
  background: none;
  border: 0;
  color: inherit;
  font: inherit;
  text-transform: inherit;
  padding: 4px 0;
  cursor: pointer;
  text-align: start;
}
.thead button:hover {
  color: var(--text);
}
.c {
  text-align: center;
}
.r {
  text-align: right;
}
@media (max-width: 1000px) {
  .thead {
    display: none;
  }
}
</style>
