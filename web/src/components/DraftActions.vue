<script setup lang="ts">
import { computed, ref } from 'vue'
import { NAlert, NButton, NInput, NModal, useMessage } from 'naive-ui'
import { Check, Undo2 } from '@lucide/vue'
import { useI18n } from 'vue-i18n'
import { panelTokenRefusal, store } from '../composables/store'
import { fakeIPDraftReview } from '../domain/fakeIP'
import DraftReview from './DraftReview.vue'

const props = defineProps<{ settings?: boolean; dnsWarningVisible?: boolean }>()
const { t } = useI18n()
const message = useMessage()
const token = ref('')
const tokenError = ref('')
const signingIn = ref(false)
const fakeIPReview = computed(() => fakeIPDraftReview(store.applied.value, store.state.config))
const legacyIngress = store.legacyIngressWarning
const ingressWarningKey = computed(() => {
  const warning = legacyIngress.value
  if (warning?.risk === 'notConfirmable') {
    return warning.transition === 'remove' ? 'primaryStillSkippedNotConfirmable' : 'primarySkipNotConfirmable'
  }
  if (warning?.transition === 'remove') return warning.risk === 'reported' ? 'primaryStillSkipped' : 'primaryMayStaySkipped'
  return warning?.risk === 'reported' ? 'primarySkip' : 'primaryMaySkip'
})
const fakeIPPreviewLimit = 3
const udpError = store.dnsUDPError
const warnUDPOptIn = computed(() => !props.dnsWarningVisible && !!store.state.config?.dns.udp_fallback &&
  !store.applied.value?.dns.udp_fallback)
const applyBlocked = computed(() => !!udpError.value || store.invalidOpenWrtScope.value || fakeIPReview.value.problems.length > 0)

function failed(error: unknown) {
  message.error((error as Error).message, { duration: 10000, closable: true })
}

async function apply() {
  if (applyBlocked.value) return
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
    <NAlert v-if="warnUDPOptIn" id="draft-udp-privacy" class="draft-udp-warning" type="warning" role="alert">
      {{ t('settings.dnsUDPPrivacy') }}
    </NAlert>
    <span role="status">{{ t('ui.draft') }}</span>
    <RouterLink v-if="store.invalidOpenWrtScope.value" :to="{ name: 'settings', query: { section: 'network' }, hash: '#openwrt-scope-settings' }">
      {{ t('openwrtScope.invalidDraft') }}
    </RouterLink>
    <RouterLink v-if="udpError" :to="{ name: 'settings', query: { section: 'dns' }, hash: '#dns-udp-fallback' }">
      {{ t(udpError) }}
    </RouterLink>
    <NAlert v-if="legacyIngress" class="draft-ingress" type="warning" role="status">
      {{ t(`interfaceRoles.confirmation.${ingressWarningKey}`, { name: legacyIngress.name }) }}
      <RouterLink v-if="legacyIngress.risk === 'notConfirmable'" :to="{ name: 'settings', query: { section: 'network' } }">
        {{ t('interfaceRoles.confirmation.networkSettings') }}
      </RouterLink>
      <RouterLink v-else :to="{ name: 'settings', query: { section: 'network' }, hash: '#expert-interface-settings' }">
        {{ t('interfaceRoles.confirmation.reviewNetwork') }}
      </RouterLink>
    </NAlert>
    <div class="draft-buttons">
      <NButton type="primary" :loading="store.state.applying" :disabled="applyBlocked"
        :aria-describedby="warnUDPOptIn ? 'draft-udp-privacy' : undefined" @click="apply">
        <template #icon><Check :size="16" /></template>
        {{ t('common.apply') }}
      </NButton>
      <DraftReview />
      <NButton :quaternary="!settings" :disabled="store.state.applying" :aria-label="t('common.discard')" @click="store.discard()">
        <template #icon><Undo2 :size="16" /></template>
        <template v-if="settings">{{ t('common.discard') }}</template>
      </NButton>
    </div>
    <NAlert v-if="fakeIPReview.problems.length" class="draft-fake-ip" type="warning" role="alert">
      {{ t('groups.fakeIPReview') }}
      <ul>
        <li v-for="({ name, problem }, index) in fakeIPReview.problems.slice(0, fakeIPPreviewLimit)" :key="index">
          <strong>{{ name }}:</strong> {{ t(`groups.fakeIPProblem.${problem}`) }}
        </li>
      </ul>
      <p v-if="fakeIPReview.problems.length > fakeIPPreviewLimit">
        {{ t('groups.fakeIPMore', { n: fakeIPReview.problems.length - fakeIPPreviewLimit }) }}
      </p>
      <div class="draft-fake-ip-links">
        <RouterLink :to="{ name: 'groups' }">{{ t('groups.fakeIPReviewGroups') }}</RouterLink>
        <RouterLink v-if="fakeIPReview.problems.some(({ problem }) => problem === 'platform')"
          :to="{ name: 'settings', query: { section: 'network' }, hash: '#interception-settings' }">{{ t('settings.intercept') }}</RouterLink>
      </div>
    </NAlert>
    <NAlert v-else-if="fakeIPReview.warnCache" class="draft-fake-ip" type="warning" role="status">
      {{ t('groups.fakeIPCacheWarning') }}
    </NAlert>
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
</template>

<style scoped>
.draft-strip, .draft-buttons {
  display: flex;
  align-items: center;
  gap: 10px;
}
.draft-strip {
  justify-content: space-between;
  flex-wrap: wrap;
  padding: 12px 42px;
  background: color-mix(in srgb, var(--warn) 12%, var(--page));
  color: var(--warn);
}
.draft-buttons { flex-direction: row-reverse; flex-wrap: wrap; }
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
.draft-ingress, .draft-fake-ip, .draft-udp-warning { flex: 0 0 100%; min-width: 0; overflow-wrap: anywhere; }
.draft-fake-ip ul { margin: 4px 0; padding-inline-start: 20px; }
.draft-fake-ip p { margin: 4px 0; }
.draft-fake-ip-links { display: flex; flex-wrap: wrap; gap: 4px 12px; }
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
  .draft-buttons, .settings-draft .draft-buttons {
    display: grid;
    grid-template-columns: 1fr auto;
    width: 100%;
  }
  .draft-buttons :deep(.review-button) { grid-row: 2; grid-column: 1 / -1; }
}
</style>
