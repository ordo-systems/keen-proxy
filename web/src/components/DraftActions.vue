<script setup lang="ts">
import { ref } from 'vue'
import { NAlert, NButton, NInput, NModal, useMessage } from 'naive-ui'
import { Check, Undo2 } from '@lucide/vue'
import { useI18n } from 'vue-i18n'
import { panelTokenRefusal, store } from '../store'

defineProps<{ settings?: boolean }>()
const { t } = useI18n()
const message = useMessage()
const token = ref('')
const tokenError = ref('')
const signingIn = ref(false)

function failed(error: unknown) {
  message.error((error as Error).message, { duration: 10000, closable: true })
}

async function apply() {
  try {
    await store.apply()
    message.success(t('shell.applied'))
  } catch (error) {
    // A panel access refusal opens the token prompt instead of a toast.
    if (!store.state.tokenRequired) failed(error)
  }
}

async function applyWithToken() {
  const credential = token.value.trim()
  if (!credential || signingIn.value) return
  token.value = ''
  tokenError.value = ''
  signingIn.value = true
  try {
    await store.applyWithToken(credential)
    message.success(t('shell.applied'))
  } catch (error) {
    if (!store.state.tokenRequired) failed(error)
    else if (panelTokenRefusal(error)) tokenError.value = t('shell.applyTokenRejected')
    // Keep the prompt open with the reason so the same draft can be retried.
    else tokenError.value = t('shell.applyTokenFailed', { error: (error as Error).message })
  } finally {
    signingIn.value = false
  }
}

function cancelToken() {
  token.value = ''
  tokenError.value = ''
  store.cancelTokenPrompt()
}
</script>

<template>
  <div v-if="store.dirty.value" class="draft-strip" :class="{ 'settings-draft': settings }">
    <span role="status">{{ t('ui.draft') }}</span>
    <RouterLink v-if="store.invalidOpenWrtScope.value" :to="{ name: 'settings', query: { section: 'network' }, hash: '#openwrt-scope-settings' }">
      {{ t('openwrtScope.invalidDraft') }}
    </RouterLink>
    <div class="draft-buttons">
      <NButton type="primary" :loading="store.state.applying" :disabled="store.invalidOpenWrtScope.value" @click="apply">
        <template #icon><Check :size="16" /></template>
        {{ t('common.apply') }}
      </NButton>
      <NButton :quaternary="!settings" :disabled="store.state.applying" :aria-label="t('common.discard')" @click="store.discard()">
        <template #icon><Undo2 :size="16" /></template>
        <template v-if="settings">{{ t('common.discard') }}</template>
      </NButton>
    </div>
    <NModal
      :show="store.state.tokenRequired"
      preset="card"
      :title="t('shell.applyTokenTitle')"
      :mask-closable="!signingIn"
      :close-on-esc="!signingIn"
      :closable="!signingIn"
      style="width: min(420px, 94vw)"
      @update:show="value => { if (!value) cancelToken() }"
    >
      <form class="token-form" @submit.prevent="applyWithToken">
        <p class="token-hint">{{ t('shell.applyTokenHint') }}</p>
        <NInput v-model:value="token" type="password" :placeholder="t('login.token')" :aria-label="t('login.token')" :disabled="signingIn" autofocus />
        <NAlert v-if="tokenError" type="error">{{ tokenError }}</NAlert>
        <NButton type="primary" attr-type="submit" :loading="signingIn" :disabled="!token.trim()">{{ t('shell.applyTokenSubmit') }}</NButton>
      </form>
    </NModal>
  </div>
</template>

<style scoped>
.draft-strip, .draft-buttons {
  display: flex;
  align-items: center;
  gap: 10px;
}
.draft-strip {
  justify-content: space-between;
  padding: 12px 42px;
  background: color-mix(in srgb, var(--warn) 12%, var(--page));
  color: var(--warn);
}
.draft-buttons { flex-direction: row-reverse; }
.settings-draft {
  justify-content: flex-end;
  flex-direction: row-reverse;
  flex-wrap: wrap;
  gap: 16px;
  max-width: 1320px;
  margin: 24px auto 0;
  padding: 20px 0 0;
  border-top: 1px solid var(--line);
  background: transparent;
  color: var(--muted);
}
.settings-draft .draft-buttons { flex-direction: row; }
.token-form {
  display: grid;
  gap: 12px;
}
.token-hint {
  margin: 0;
  color: var(--muted);
}
@media (max-width: 540px) {
  .draft-strip { font-size: 13px; }
  .draft-strip:not(.settings-draft) { padding: 10px 18px; }
  .settings-draft { justify-content: flex-start; flex-direction: column; align-items: flex-start; }
}
</style>
