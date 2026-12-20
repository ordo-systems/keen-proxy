<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { NAlert, NButton, NCard, NCheckbox, NInput, NModal, NSpace, NSwitch, NTimePicker } from 'naive-ui'
import { Download } from '@lucide/vue'
import { api } from '../api'
import { ApiError } from '../apiError'
import { formatBuild } from '../utils/buildIdentity'
import { store } from '../composables/store'
import type { UpdatePreferences, UpdateSelection, UpdateStatus } from '../types'
import { canMigrateToPackage, installWithMigrationPreference, migrationPreferred, migrationUnsupported, releaseSelection, saveMigrationChoice } from '../domain/updateConfirmation'
import type { MigrationChoice } from '../domain/updateConfirmation'
import { updateActionAvailable, updateJobMessage, updatePanelMode, updatesAvailable } from '../domain/updatePanel'

type Release = { target: string; rollback: boolean; managed: boolean; current?: string; savedMigration?: boolean }
type Mutation = { kind: 'schedule'; prefs: UpdatePreferences }
  | { kind: 'install'; release: Release; choice?: MigrationChoice }
  | { kind: 'migration'; choice: MigrationChoice }
type Action = Mutation | { kind: 'check' }

const { t, locale } = useI18n()
const status = ref<UpdateStatus>()
const mode = computed(() => status.value && updatePanelMode(status.value))
const supported = computed(() => !!status.value && updatesAvailable(status.value))
const raw = computed(() => mode.value === 'installer')
const docsRoot = import.meta.env.MODE === 'demo' ? '../' : 'https://ordo-systems.github.io/keen-proxy/'
const recoveryUrl = computed(() => `${docsRoot}${locale.value === 'ru' ? 'ru/' : ''}getting-started/#updates-and-recovery`)
const build = computed(() => store.state.status?.build)
const enabled = ref(false)
const time = ref<string | null>(null)
const savedSchedule = ref<UpdatePreferences>()
const savedMigration = computed(() => !!status.value && migrationPreferred(status.value.prefs))
const packageMigrationUnsupported = computed(() => migrationUnsupported(status.value))
const busy = ref<Action['kind']>()
const error = ref('')
const readFailed = ref(false)
const olderPanel = ref(false)
const tokenAction = ref<Mutation>()
const token = ref('')
const release = ref<Release>()
const releaseMigration = ref(false)
const routerClock = computed(() => status.value?.router_time?.slice(11, 16))
const routingDraft = computed(() => store.dirty.value || store.state.applying)
const scheduleDraft = computed(() => {
  const prefs = savedSchedule.value
  return prefs !== undefined && (prefs.enabled !== enabled.value || prefs.time !== time.value)
})
const running = computed(() => status.value?.job?.state === 'running')
const jobMessage = computed(() => status.value && updateJobMessage(status.value))
const locked = computed(() => busy.value !== undefined || running.value)
const releaseMigrationChoice = computed(() => release.value?.savedMigration !== undefined)
const releaseMigrationUnavailable = computed(() => {
  const candidate = release.value
  return !!candidate && releaseMigrationChoice.value && releaseMigration.value &&
    !!confirmedSelection(candidate, false) && !canMigrateToPackage(status.value, candidate)
})
const releaseReady = computed(() => !!release.value && !!confirmedSelection(release.value, releaseMigration.value))

let timer: ReturnType<typeof setInterval> | undefined
let refreshing = false
let refreshEpoch = 0

// Pending responses may omit saved preferences. Keep edits through polling and recovery.
function accept(next: UpdateStatus, syncSchedule = false) {
  if (updatesAvailable(next)) {
    if (!scheduleDraft.value || syncSchedule) {
      enabled.value = next.prefs.enabled
      time.value = next.prefs.time
    }
    savedSchedule.value = next.prefs
  }
  status.value = next
  if (mode.value === 'migration-preference-error') release.value = undefined
}

async function refresh() {
  if (refreshing || busy.value) return
  refreshing = true
  const epoch = refreshEpoch
  try {
    const next = await api.updates()
    if (epoch !== refreshEpoch) return
    readFailed.value = false
    olderPanel.value = false
    accept(next)
    if (tokenAction.value && !updateActionAvailable(next)) stateChanged()
  } catch (err) {
    if (epoch !== refreshEpoch) return
    // A successful rollback may restart a version with no update endpoint.
    if (err instanceof ApiError && err.status === 404) {
      olderPanel.value = true
      if (tokenAction.value) stateChanged()
    }
    else if (!status.value) readFailed.value = true
  } finally {
    refreshing = false
  }
}

onMounted(() => {
  void refresh()
  timer = setInterval(refresh, 5000)
})
onUnmounted(() => {
  clearInterval(timer)
  refreshEpoch++
  token.value = ''
})

function closeToken() {
  tokenAction.value = undefined
  token.value = ''
}

function sameInstallation(candidate: Release) {
  return !!status.value && supported.value && status.value.current === candidate.current &&
    !!status.value.package_managed === candidate.managed
}

function confirmedSelection(candidate: Release, migrate: boolean, expected = candidate.savedMigration): UpdateSelection | undefined {
  if (sameInstallation(candidate) && !routingDraft.value && (expected === undefined || savedMigration.value === expected)) {
    return releaseSelection(status.value, candidate, migrate)
  }
}

function stateChanged() {
  closeToken()
  error.value = mode.value === 'migration-preference-error' ? '' : t('updates.stateChanged')
}

async function saveMigrationPreferences(prefs: UpdatePreferences) {
  const next = await api.saveUpdatePreferences(prefs)
  accept(next)
  return next
}

async function submit(action: Action) {
  const current = status.value
  if (!current || !updateActionAvailable(current) || olderPanel.value) return stateChanged()
  switch (action.kind) {
    case 'check':
      accept(await api.checkUpdates())
      break
    case 'schedule':
      accept(await api.saveUpdatePreferences(action.prefs), true)
      break
    case 'migration': {
      if (!await saveMigrationChoice(action.choice, current, saveMigrationPreferences)) return stateChanged()
      break
    }
    case 'install': {
      const { release, choice } = action
      const migrate = choice?.selected ?? false
      const selection = confirmedSelection(release, migrate, choice?.expected)
      if (!selection) return stateChanged()
      const installed = await installWithMigrationPreference(selection, choice, current, saveMigrationPreferences,
        async request => {
          // A schedule can start or a routing draft can change while the choice is saving.
          if (!confirmedSelection(release, migrate, choice?.expected)) return stateChanged()
          accept(await api.installUpdate(request))
        })
      if (!installed) return stateChanged()
      break
    }
  }
  closeToken()
}

function handleError(err: unknown, action: Action, signIn: boolean) {
  const code = err instanceof ApiError ? err.status : undefined
  if (code === 403 && action.kind !== 'check') {
    tokenAction.value = action
    if (signIn) error.value = t('updates.tokenRejected')
    return
  }
  if (signIn && code === 401) {
    error.value = t('updates.tokenRejected')
    return
  }
  closeToken()
  error.value = t(code === 409 ? 'updates.stateChanged' : 'updates.requestFailed')
}

async function run(action: Action, signIn = false) {
  if (busy.value) return
  busy.value = action.kind
  refreshEpoch++
  error.value = ''
  try {
    if (signIn) {
      const credential = token.value.trim()
      token.value = ''
      await api.login(credential)
    }
    if (action.kind === 'migration' || action.kind === 'install' || signIn) {
      // Re-read before a write that depends on ownership, the release, or saved preferences.
      accept(await api.updates())
    }
    await submit(action)
  } catch (err) {
    handleError(err, action, signIn)
  } finally {
    busy.value = undefined
  }
}

function confirmRelease(target: string, rollback: boolean) {
  releaseMigration.value = savedMigration.value
  release.value = {
    target, rollback, managed: !!status.value?.package_managed, current: status.value?.current,
    savedMigration: raw.value && !rollback && !packageMigrationUnsupported.value ? savedMigration.value : undefined,
  }
}

function installRelease() {
  if (!release.value || locked.value || !releaseReady.value) return
  const expected = release.value.savedMigration
  const choice = expected === undefined ? undefined : { expected, selected: releaseMigration.value }
  const action: Mutation = { kind: 'install', release: release.value, choice }
  release.value = undefined
  void run(action)
}

function changeMigration(selected: boolean) {
  void run({ kind: 'migration', choice: { expected: savedMigration.value, selected } })
}

function saveSchedule() {
  if (time.value) void run({ kind: 'schedule', prefs: { enabled: enabled.value, time: time.value } })
}

function signInAndContinue() {
  if (tokenAction.value && token.value.trim()) void run(tokenAction.value, true)
}

function reloadPanel() {
  window.location.reload()
}
</script>

<template>
  <NCard size="small">
    <template #header><span class="update-heading"><Download :size="16" /> {{ t('updates.title') }}</span></template>
    <NAlert v-if="status?.demo" type="info">{{ t('updates.demoHint') }}</NAlert>
    <dl v-if="build || status?.current || supported || status?.package_managed" class="release-versions">
      <div v-if="build">
        <dt>{{ t('build.running') }}</dt>
        <dd><strong>{{ build.version ?? t('ui.unknown') }}</strong></dd>
      </div>
      <div v-if="build">
        <dt>{{ t('build.label') }}</dt>
        <dd><code>{{ formatBuild(build) }}</code></dd>
      </div>
      <div v-if="status?.current && status.current !== build?.version">
        <dt>{{ t('updates.current') }}</dt>
        <dd><strong>{{ status.current ?? t('ui.unknown') }}</strong></dd>
      </div>
      <div v-if="supported || status?.package_managed">
        <dt>{{ t('updates.installation') }}</dt>
        <dd>{{ t(status?.package_managed ? 'updates.packageInstallation' : 'updates.rawInstallation') }}</dd>
      </div>
      <div v-if="raw && status?.previous">
        <dt>{{ t('updates.previous') }}</dt>
        <dd>{{ status.previous }}</dd>
      </div>
      <div v-if="supported && status?.latest && !status.check_failed">
        <dt>{{ t('build.available') }}</dt>
        <dd class="available-release"><strong>{{ status.latest }}</strong></dd>
      </div>
    </dl>
    <NAlert v-if="mode === 'recovery'" type="warning" role="alert" :title="t('updates.packageRecoveryTitle')">
      <div v-if="status?.job?.state === 'failed'">{{ t('updates.packageRecoveryFailed', { version: status.job.target }) }}</div>
      <div>{{ t('updates.packageRecoveryHint') }}</div>
      <a :href="recoveryUrl" target="_blank" rel="noreferrer">{{ t('updates.packageRecoveryGuide') }}</a>
    </NAlert>
    <NAlert
      v-else-if="mode === 'migration-preference-error'"
      type="error"
      role="alert"
      :title="t('updates.migrationPreferenceErrorTitle')"
    >
      {{ t('updates.migrationPreferenceErrorHint') }}
    </NAlert>
    <NAlert v-else-if="olderPanel" type="info">
      {{ t('updates.olderPanel') }}
      <div><NButton text size="small" :disabled="routingDraft || scheduleDraft" @click="reloadPanel">{{ t('updates.reload') }}</NButton></div>
    </NAlert>
    <p v-else-if="!status" class="muted">{{ t(readFailed ? 'updates.readFailed' : 'updates.loading') }}</p>
    <div v-else :class="{ 'update-body': mode !== 'unavailable' }">
      <p v-if="mode === 'unavailable'" class="muted">{{ t('updates.unavailable') }}</p>
      <template v-if="supported">
        <span v-if="status.checked_at && !status.check_failed && !status.latest" class="muted">{{ t('updates.upToDate') }}</span>
        <NAlert v-if="status.check_failed" type="warning">{{ t('updates.checkFailed') }}</NAlert>

        <NSpace>
          <NButton size="small" :disabled="locked" :loading="busy === 'check'" @click="run({ kind: 'check' })">
            {{ t('updates.check') }}
          </NButton>
          <NButton v-if="status.latest && !status.check_failed" type="primary" size="small" :disabled="locked || routingDraft" @click="confirmRelease(status.latest, false)">
            {{ t('updates.install') }}
          </NButton>
          <NButton v-if="raw && status.previous" size="small" :disabled="locked || routingDraft" @click="confirmRelease(status.previous, true)">
            {{ t('updates.rollback') }}
          </NButton>
        </NSpace>
        <p v-if="routingDraft" class="muted">{{ t('updates.unsavedRouting') }}</p>
      </template>

      <NAlert v-if="status.job && (mode !== 'unavailable' || status.job.state === 'failed')" :type="status.job.state === 'failed' ? 'error' : status.job.state === 'success' ? 'success' : 'info'">
        {{ jobMessage ? t(jobMessage.key, jobMessage.params) : '' }}
        <div v-if="status.job.state === 'success' && !status.demo">
          <NButton text size="small" :disabled="routingDraft || scheduleDraft" @click="reloadPanel">{{ t('updates.reload') }}</NButton>
        </div>
      </NAlert>

      <div v-if="raw" class="update-schedule">
        <template v-if="packageMigrationUnsupported">
          <p class="muted">{{ t('updates.packageMigrationUnsupported') }}</p>
        </template>
        <template v-else>
          <NCheckbox
            :checked="savedMigration"
            :disabled="locked"
            aria-describedby="saved-package-migration-note"
            @update:checked="changeMigration"
          >{{ t('updates.migrateToPackage') }}</NCheckbox>
          <p id="saved-package-migration-note" class="muted">{{ t('updates.migrateToPackageHint') }}</p>
          <span v-if="busy === 'migration'" class="muted" role="status">{{ t('updates.savingMigration') }}</span>
        </template>
      </div>
      <div v-if="supported" class="update-schedule">
        <NSpace align="center">
          <NSwitch v-model:value="enabled" :disabled="locked" :aria-label="t('updates.auto')" />
          <strong>{{ t('updates.auto') }}</strong>
        </NSpace>
        <p class="muted">{{ t(enabled ? (status.demo ? 'updates.demoOnHint' : 'updates.onHint') : 'updates.offHint') }}</p>
        <NSpace align="center">
          <NTimePicker v-model:formatted-value="time" size="small" format="HH:mm" :clearable="false" :disabled="locked || !enabled" :aria-label="t('updates.time')" />
          <NButton size="small" :disabled="locked || !scheduleDraft || !time" :loading="busy === 'schedule'" @click="saveSchedule">
            {{ t('updates.save') }}
          </NButton>
        </NSpace>
        <span v-if="routerClock" class="muted">{{ t(status.demo ? 'updates.demoClock' : 'updates.routerTime', { time: routerClock }) }}</span>
      </div>
    </div>
    <NAlert v-if="error && !tokenAction" type="error" role="alert" class="update-error">{{ error }}</NAlert>
    <NModal
      :show="release !== undefined"
      preset="card"
      :title="t(release?.rollback ? 'updates.rollback' : 'updates.install')"
      style="width: min(460px, 94vw)"
      @update:show="value => { if (!value) release = undefined }"
    >
      <form v-if="release" class="update-body" @submit.prevent="installRelease">
        <p>{{ t(status?.demo ? 'updates.demoConfirm' : 'updates.confirm', { version: release.target }) }}</p>
        <template v-if="releaseMigrationChoice">
          <NCheckbox v-model:checked="releaseMigration" aria-describedby="confirm-package-migration-note">
            {{ t('updates.migrateToPackage') }}
          </NCheckbox>
          <p id="confirm-package-migration-note" class="muted">
            {{ t(releaseMigration ? 'updates.confirmMigrationOn' : 'updates.confirmMigrationOff') }}
          </p>
        </template>
        <NAlert v-if="releaseMigrationUnavailable" type="warning">{{ t('updates.packageUnavailable') }}</NAlert>
        <NAlert v-else-if="!releaseReady" type="warning">
          {{ t(routingDraft ? 'updates.unsavedRouting' : 'updates.stateChanged') }}
        </NAlert>
        <NSpace justify="end">
          <NButton @click="release = undefined">{{ t('common.cancel') }}</NButton>
          <NButton type="primary" attr-type="submit" :disabled="locked || !releaseReady">
            {{ t(release.rollback ? 'updates.rollback' : 'updates.install') }}
          </NButton>
        </NSpace>
      </form>
    </NModal>
    <NModal
      :show="tokenAction !== undefined"
      preset="card"
      :title="t('updates.tokenTitle')"
      :mask-closable="!busy"
      :close-on-esc="!busy"
      :closable="!busy"
      style="width: min(420px, 94vw)"
      @update:show="value => { if (!value) closeToken() }"
    >
      <form class="update-body" @submit.prevent="signInAndContinue">
        <p class="muted">{{ t('updates.tokenHint') }}</p>
        <NInput v-model:value="token" type="password" :placeholder="t('login.token')" :aria-label="t('login.token')" :disabled="!!busy" autofocus />
        <NAlert v-if="error" type="error">{{ error }}</NAlert>
        <NButton type="primary" attr-type="submit" :loading="!!busy" :disabled="!token.trim()">{{ t('updates.authorize') }}</NButton>
      </form>
    </NModal>
  </NCard>
</template>

<style scoped>
.update-heading {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px 16px;
}
.release-versions {
  margin: 12px 0;
  border: 1px solid var(--line);
  border-radius: 8px;
}
.release-versions div {
  display: grid;
  grid-template-columns: minmax(155px, 1fr) 1.5fr;
  gap: 12px;
  padding: 10px 12px;
}
.release-versions div + div {
  border-top: 1px solid var(--line);
}
.release-versions dt {
  color: var(--muted);
}
.release-versions dd {
  margin: 0;
  overflow-wrap: anywhere;
}
.available-release {
  color: var(--accent);
}
@media (max-width: 600px) {
  .release-versions div {
    grid-template-columns: 1fr;
    gap: 4px;
  }
}
.update-body,
.update-schedule {
  display: grid;
  gap: 12px;
}
.update-body p {
  margin: 0;
}
.update-schedule {
  border-top: 1px solid var(--line);
  padding-top: 12px;
}
.update-schedule > :deep(.n-checkbox) {
  justify-self: start;
}
.update-error {
  margin-top: 12px;
}
</style>
