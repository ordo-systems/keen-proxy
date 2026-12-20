<script setup lang="ts">
import { ref } from 'vue'
import { NAlert, NButton, NModal } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { store } from '../composables/store'

const { t } = useI18n()
const open = ref(false)
</script>

<template>
  <NButton class="review-button" :disabled="store.state.applying" @click="open = true">
    {{ t('review.title') }}
  </NButton>
  <NModal v-model:show="open" preset="card" :title="t('review.title')" :aria-label="t('review.title')"
    style="width: min(620px, 94vw)">
    <div class="review">
      <NAlert v-if="store.applied.value?.revision !== store.state.config?.revision" type="warning">
        {{ t('settings.staleConfig') }}
      </NAlert>
      <p v-if="!store.review.value.length">{{ t('review.empty') }}</p>
      <details v-for="{ section, added, changed, removed, rows } in store.review.value" :key="section">
        <summary>
          <strong>{{ t(`review.sections.${section}`) }}</strong>
          <span>{{ t('review.counts', { added, changed, removed }) }}</span>
        </summary>
        <ul>
          <li v-for="(row, index) in rows" :key="index">
            <strong>{{ t(`review.${row.change}`) }}<template v-if="row.name"> · {{ row.name }}</template></strong>
            <div v-for="(detail, i) in row.details" :key="i">{{ detail }}</div>
          </li>
        </ul>
      </details>
    </div>
  </NModal>
</template>

<style scoped>
.review { max-height: 65vh; overflow: auto; overflow-wrap: anywhere; }
details + details { border-top: 1px solid var(--line); }
summary { padding: 12px 0; cursor: pointer; }
summary span { display: block; color: var(--muted); font-size: 13px; }
ul { list-style: none; margin: 0; padding: 0 16px; }
li { margin-bottom: 12px; }
</style>
