<script setup lang="ts">
import { computed } from 'vue'
import { NButton } from 'naive-ui'
import { FileText, LockKeyhole } from '@lucide/vue'
import { useI18n } from 'vue-i18n'
import type { Connection } from '../../types'
import { protocolOf, serverOf } from '../../utils/conn'
import { boundRouterInterface } from '../../domain/routerInterface'

// Step 2: displays the validated connection summary and saves it to the shared draft.
const props = defineProps<{
  validated: Connection
  filename: string
  method: string
  isRouterInterface: boolean
  canUseRouterDevice: boolean
  busy: boolean
}>()

const emit = defineEmits<{
  back: []
  save: []
}>()

const { t } = useI18n()
const reviewedDevice = computed(() => boundRouterInterface(props.validated))
</script>

<template>
  <div class="split-view">
    <section>
      <h2>{{ t('ui.review') }}</h2>
      <div v-if="filename" class="data-row">
        <FileText :size="24" />
        <b>{{ filename }}</b>
        <span>{{ t('ui.fileParsed') }}</span>
      </div>
      <div class="data-row">
        <span>{{ t('dialog.name') }}</span>
        <b>{{ validated.name }}</b>
      </div>
      <div class="data-row">
        <span>{{ t('ui.typeMethod') }}</span>
        <b>{{ reviewedDevice ? t('ui.routerVPN') : protocolOf(validated) }}</b>
      </div>
      <div v-if="reviewedDevice" class="data-row">
        <span>{{ t('ui.routerEditDevice') }}</span>
        <b class="mono">{{ reviewedDevice }}</b>
      </div>
      <div v-else-if="serverOf(validated).host || serverOf(validated).port" class="data-row">
        <span>{{ t('ui.server') }}</span>
        <b>{{ [serverOf(validated).host, serverOf(validated).port].filter(Boolean).join(':') }}</b>
      </div>
      <div v-if="validated.wireguard" class="data-row">
        <span>{{ t('ui.address') }}</span>
        <b>{{ validated.wireguard.address.join(', ') }}</b>
      </div>
      <div v-if="!reviewedDevice" class="data-row">
        <LockKeyhole :size="20" />
        <span>{{ t('ui.protected') }}</span>
      </div>
    </section>
    <aside class="detail-pane">
      <p class="pill ok">{{ t('ui.formatOK') }}</p>
      <p class="muted">{{ t('ui.connectivityLater') }}</p>
      <p v-if="validated.type === 'amneziawg'" class="muted">{{ t('ui.confPolicy') }}</p>
      <p v-if="validated.type === 'wireguard' && (method === 'file' || method === 'conf')" class="muted">
        {{ t('ui.wgPortPolicy') }}
      </p>
      <p v-if="method === 'file' || method === 'json'">
        {{ t('ui.importOnly') }}
      </p>
      <NButton
        type="primary"
        size="large"
        :loading="busy"
        :disabled="busy || (isRouterInterface && !canUseRouterDevice)"
        @click="emit('save')"
      >{{ t('ui.saveDraft') }}</NButton>
    </aside>
    <div class="wizard-actions">
      <NButton :disabled="busy" @click="emit('back')">{{ t('ui.back') }}</NButton>
    </div>
  </div>
</template>

<style scoped>
h2 {
  font-size: 24px;
  margin: 0 0 16px;
}
.detail-pane > .n-button {
  margin-top: 28px;
}
.wizard-actions {
  grid-column: 1/-1;
  display: flex;
  justify-content: space-between;
  padding-top: 20px;
  border-top: 1px solid var(--line);
  gap: 16px;
}
@media (max-width: 720px) {
  .wizard-actions {
    position: sticky;
    bottom: 0;
    background: var(--page);
    padding: 14px 0;
  }
  .wizard-actions .n-button {
    min-height: 44px;
  }
}
</style>
