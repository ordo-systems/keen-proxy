<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { NAlert, NButton, NInput, NModal, useMessage } from 'naive-ui'
import { api } from '../api'
import { ApiError } from '../apiError'
import {
  canSubmitEntwareInstall,
  entwareInstallOutcome,
  missingEntwarePackages,
  nextConfirmedApplicable,
  shouldShowEntwarePackagesPanel,
} from '../domain/entwarePackages'
import type { EntwarePackageDiagnostics } from '../types'

const { t, te } = useI18n()
const message = useMessage()
const status = ref<EntwarePackageDiagnostics>()
const confirmedApplicable = ref(false)
const open = ref(false)
const refreshing = ref(false)
const loading = ref(false)
const token = ref('')
const probeError = ref(false)
const actionError = ref('')
const errorDetail = ref('')

const showPanel = computed(() => shouldShowEntwarePackagesPanel(confirmedApplicable.value))
const showToken = computed(() => status.value?.token_required ?? false)
const missingPackages = computed(() => missingEntwarePackages(status.value))
const missingList = computed(() => missingPackages.value.map((pkg) => pkg.name).join(', '))
const canSubmit = computed(() =>
  canSubmitEntwareInstall({
    open: open.value,
    status: status.value,
    refreshing: refreshing.value,
    loading: loading.value,
    token: token.value,
  }),
)

function packagePurpose(name: string): string {
  const key = `entwarePackages.purposes.${name}`
  return te(key) ? t(key) : ''
}

async function refresh() {
  if (refreshing.value || loading.value) return
  refreshing.value = true
  probeError.value = false
  try {
    const next = await api.entwarePackages()
    status.value = next
    confirmedApplicable.value = nextConfirmedApplicable(confirmedApplicable.value, next)
  } catch {
    status.value = undefined
    probeError.value = true
  } finally {
    refreshing.value = false
  }
}

function confirmInstall() {
  token.value = ''
  actionError.value = ''
  errorDetail.value = ''
  open.value = true
}

function dismiss() {
  if (loading.value) return
  open.value = false
  token.value = ''
}

async function submit() {
  if (!canSubmit.value) return
  const oneShotToken = showToken.value ? token.value.trim() : undefined
  token.value = ''
  loading.value = true
  actionError.value = ''
  errorDetail.value = ''
  try {
    const next = await api.installEntwarePackages(oneShotToken)
    status.value = next
    confirmedApplicable.value = nextConfirmedApplicable(confirmedApplicable.value, next)
    if (entwareInstallOutcome(next) === 'ready') {
      message.success(t('entwarePackages.installedAll'))
    } else {
      message.warning(t('entwarePackages.installUnverified'))
    }
    open.value = false
  } catch (err) {
    const code = err instanceof ApiError ? err.status : undefined
    actionError.value = code === 403 ? 'entwarePackages.installDenied'
      : code === 409 ? 'entwarePackages.installConflict' : 'entwarePackages.installFailed'
    if (err instanceof ApiError && (code === 409 || code === 422)) {
      errorDetail.value = oneShotToken ? err.message.replaceAll(oneShotToken, '[redacted]') : err.message
    }
  } finally {
    token.value = ''
    loading.value = false
    if (actionError.value) await refresh()
  }
}

onMounted(refresh)
</script>

<template>
  <section v-if="showPanel" class="entware-panel" aria-labelledby="entware-packages-heading">
    <header class="entware-heading">
      <div>
        <h2 id="entware-packages-heading">{{ t('entwarePackages.title') }}</h2>
        <p class="muted">{{ t('entwarePackages.intro') }}</p>
      </div>
      <div class="entware-actions">
        <NButton
          v-if="status?.can_install"
          type="primary"
          :disabled="refreshing || loading || open"
          @click="confirmInstall"
        >
          {{ t('entwarePackages.install') }}
        </NButton>
        <NButton :loading="refreshing" :disabled="loading || open" @click="refresh">
          {{ t('entwarePackages.checkAgain') }}
        </NButton>
      </div>
    </header>
    <NAlert v-if="probeError" type="error" class="entware-alert">
      {{ t('entwarePackages.probeFailed') }}
    </NAlert>
    <div v-else-if="status" aria-live="polite">
      <NAlert v-if="!status.opkg_available" type="warning" class="entware-alert">
        {{ t('entwarePackages.opkgMissing') }}
      </NAlert>
      <NAlert v-if="status.config_unreadable" type="warning" class="entware-alert">
        {{ t('entwarePackages.configUnreadable') }}
      </NAlert>
      <NAlert v-if="status.config_issues.length > 0" type="warning" class="entware-alert">
        {{ t('entwarePackages.configIssues', { options: status.config_issues.join(', ') }) }}
      </NAlert>
      <div v-for="pkg in status.packages" :key="pkg.name" class="entware-row">
        <div>
          <code>{{ pkg.name }}</code>
          <p v-if="packagePurpose(pkg.name)" class="muted">{{ packagePurpose(pkg.name) }}</p>
        </div>
        <span :class="pkg.installed ? 'state-installed' : 'state-missing'">
          {{ t(pkg.installed ? 'entwarePackages.installed' : 'entwarePackages.missing') }}
        </span>
      </div>
    </div>
  </section>
  <NModal
    :show="open"
    preset="dialog"
    :title="t('entwarePackages.confirm')"
    :closable="!loading"
    :mask-closable="!loading"
    :close-on-esc="!loading"
    @update:show="!$event && dismiss()"
  >
    <p>{{ t('entwarePackages.confirmPackages', { packages: missingList }) }}</p>
    <p class="muted">{{ t('entwarePackages.confirmNote') }}</p>
    <p v-if="showToken" class="muted">{{ t('entwarePackages.tokenNote') }}</p>
    <label v-if="showToken">
      {{ t('entwarePackages.token') }}
      <NInput
        v-model:value="token"
        type="password"
        placeholder=""
        :input-props="{ autocomplete: 'off' }"
        :disabled="loading || refreshing"
        @keydown.enter="submit"
      />
    </label>
    <NAlert v-if="actionError" type="error" class="entware-error" role="alert">
      {{ t(actionError) }}
      <details v-if="errorDetail">
        <summary>{{ t('entwarePackages.errorDetail') }}</summary>
        {{ errorDetail }}
      </details>
    </NAlert>
    <template #action>
      <NButton :disabled="loading" @click="dismiss">{{ t('entwarePackages.cancel') }}</NButton>
      <NButton type="primary" :loading="loading" :disabled="!canSubmit" @click="submit">
        {{ t('entwarePackages.install') }}
      </NButton>
    </template>
  </NModal>
</template>

<style scoped>
.entware-panel {
  padding: 18px;
  margin-bottom: 24px;
  border: 1px solid var(--line);
  border-radius: 10px;
}
.entware-heading, .entware-row {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 10px 20px;
}
.entware-heading h2 { margin: 0 0 4px; font-size: 18px; }
.entware-panel p { margin: 4px 0 0; }
.entware-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.entware-alert { margin-top: 12px; }
.entware-row { border-top: 1px solid var(--line); margin-top: 12px; padding-top: 12px; }
.state-installed { font-weight: 600; }
.state-missing { font-weight: 600; color: var(--warn, #d03050); }
.entware-error { margin-top: 12px; }
</style>
