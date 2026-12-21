<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { NAlert, NButton, NCard, NCheckbox, NInput, NModal, NSpace, NSwitch, NTimePicker, useMessage } from 'naive-ui'
import { Download } from '@lucide/vue'
import { api } from '../api'
import { ApiError } from '../apiError'
import { formatBuild } from '../utils/buildIdentity'
import { store } from '../composables/store'
import type { EntwarePackageDiagnostics, UpdateInstallerLog, UpdatePreferences, UpdateSelection, UpdateStatus } from '../types'
import { canMigrateToPackage, installWithMigrationPreference, migrationPreferred, migrationPrereqIssue, migrationUnsupported, releaseSelection, saveMigrationChoice } from '../domain/updateConfirmation'
import type { MigrationChoice } from '../domain/updateConfirmation'
import { missingEntwarePackages } from '../domain/entwarePackages'
import { updateActionAvailable, updateJobMessage, updatePanelMode, updatesAvailable } from '../domain/updatePanel'

type Release = { target: string; rollback: boolean; managed: boolean; current?: string; savedMigration?: boolean }
type Mutation = { kind: 'schedule'; prefs: UpdatePreferences }
  | { kind: 'install'; release: Release; choice?: MigrationChoice }
  | { kind: 'migration'; choice: MigrationChoice }
  | { kind: 'install-prereqs' }
type Action = Mutation | { kind: 'check' }

const { t, locale } = useI18n()
const message = useMessage()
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
const entwarePrereqs = ref<EntwarePackageDiagnostics>()
const prereqsLoading = ref(false)
const prereqsError = ref(false)
const prereqsInstallError = ref('')
const logOpen = ref(false)
const logLoading = ref(false)
const logError = ref(false)
const installerLog = ref<UpdateInstallerLog>()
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
const prereqIssue = computed(() =>
  raw.value && !status.value?.demo
    ? migrationPrereqIssue(entwarePrereqs.value, prereqsLoading.value, prereqsError.value)
    : null,
)
const missingPrereqList = computed(() =>
  missingEntwarePackages(entwarePrereqs.value).map((p) => p.name).join(', '),
)
const releaseMigrationPrereqBlocked = computed(() =>
  !!release.value && !release.value.rollback && releaseMigrationChoice.value && releaseMigration.value && prereqIssue.value !== null,
)
const prereqMessage = computed(() => {
  switch (prereqIssue.value) {
    case 'loading':
      return t('updates.prereqsLoading')
    case 'probe-failed':
      return t('updates.prereqsProbeFailed')
    case 'missing-packages':
      return t('updates.prereqsMissing', { packages: missingPrereqList.value })
    case 'opkg-unavailable':
      return t('updates.prereqsOpkgUnavailable')
    case 'config-issues':
      return entwarePrereqs.value?.config_unreadable
        ? t('updates.prereqsConfigUnreadable')
        : t('updates.prereqsConfigIssues', { options: (entwarePrereqs.value?.config_issues ?? []).join(', ') })
    default:
      return ''
  }
})

let timer: ReturnType<typeof setInterval> | undefined
let refreshing = false
let refreshEpoch = 0
let prereqsSeq = 0
let logEpoch = 0
let prevJobKey = ''

async function fetchEntwarePrereqs() {
  const seq = ++prereqsSeq
  prereqsLoading.value = true
  try {
    const next = await api.entwarePackages()
    if (seq !== prereqsSeq) return
    entwarePrereqs.value = next
    prereqsError.value = false
  } catch {
    if (seq !== prereqsSeq) return
    prereqsError.value = true
  } finally {
    if (seq === prereqsSeq) prereqsLoading.value = false
  }
}

async function fetchLog(silent = false) {
  const epoch = ++logEpoch
  if (!silent) logLoading.value = true
  try {
    const next = await api.updateLog()
    if (epoch !== logEpoch) return
    installerLog.value = next
    logError.value = false
  } catch {
    if (epoch !== logEpoch) return
    logError.value = true
  } finally {
    if (epoch === logEpoch) logLoading.value = false
  }
}

function toggleLog() {
  logOpen.value = !logOpen.value
  if (logOpen.value) void fetchLog()
}

async function copyLog() {
  const text = installerLog.value?.content
  if (!text) return
  try {
    if (!navigator.clipboard?.writeText) throw new Error('clipboard unavailable')
    await navigator.clipboard.writeText(text)
    message.success(t('updates.logCopied'))
  } catch {
    // Fallback for HTTP router panels where the Clipboard API is unavailable.
    const textarea = document.createElement('textarea')
    textarea.value = text
    textarea.setAttribute('readonly', '')
    textarea.style.position = 'fixed'
    textarea.style.opacity = '0'
    document.body.appendChild(textarea)
    textarea.select()
    let copied = false
    try {
      copied = document.execCommand('copy')
    } finally {
      document.body.removeChild(textarea)
    }
    if (copied) message.success(t('updates.logCopied'))
    else message.warning(t('updates.logCopyFailed'))
  }
}

watch(
  () => raw.value && !status.value?.demo,
  (active) => {
    if (active) void fetchEntwarePrereqs()
  },
  { immediate: true },
)

// Pending responses may omit saved preferences. Keep edits through polling and recovery.
// Returns true when this transition already initiated a log fetch.
function accept(next: UpdateStatus, syncSchedule = false): boolean {
  if (updatesAvailable(next)) {
    if (!scheduleDraft.value || syncSchedule) {
      enabled.value = next.prefs.enabled
      time.value = next.prefs.time
    }
    savedSchedule.value = next.prefs
  }
  status.value = next
  if (mode.value === 'migration-preference-error') release.value = undefined
  const nextJobKey = next.job ? `${next.job.state}:${next.job.target}` : ''
  const jobChanged = nextJobKey !== prevJobKey
  prevJobKey = nextJobKey
  if (jobChanged) {
    if (next.job?.state === 'running') {
      installerLog.value = undefined
      logError.value = false
    }
    if (next.job?.state === 'failed') {
      logOpen.value = true
      void fetchLog(!!installerLog.value)
      return true
    } else if (logOpen.value && next.job) {
      void fetchLog(!!installerLog.value)
      return true
    }
  }
  return false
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
    const alreadyFetched = accept(next)
    if (!alreadyFetched && logOpen.value && next.job?.state === 'running') void fetchLog(true)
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
  prereqsSeq++
  logEpoch++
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
    case 'install-prereqs': {
      const seq = ++prereqsSeq
      prereqsLoading.value = false
      const next = await api.installEntwarePackages()
      if (seq === prereqsSeq) {
        entwarePrereqs.value = next
        prereqsError.value = false
        if (!next.ready) prereqsInstallError.value = t('entwarePackages.installUnverified')
      }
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
  if (action.kind === 'install-prereqs') {
    prereqsInstallError.value = t(code === 409 ? 'entwarePackages.installConflict' : 'entwarePackages.installFailed')
    void fetchEntwarePrereqs()
    return
  }
  error.value = t(code === 409 ? 'updates.stateChanged' : 'updates.requestFailed')
}

async function run(action: Action, signIn = false) {
  if (busy.value) return
  busy.value = action.kind
  refreshEpoch++
  if (action.kind === 'install-prereqs') prereqsInstallError.value = ''
  else error.value = ''
  try {
    if (signIn) {
      const credential = token.value.trim()
      token.value = ''
      await api.login(credential)
    }
    if (action.kind === 'migration' || action.kind === 'install' || (signIn && action.kind !== 'install-prereqs')) {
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
  prereqsInstallError.value = ''
  release.value = {
    target, rollback, managed: !!status.value?.package_managed, current: status.value?.current,
    savedMigration: raw.value && !rollback && !packageMigrationUnsupported.value ? savedMigration.value : undefined,
  }
  if (!rollback && raw.value && !status.value?.demo) {
    void fetchEntwarePrereqs()
  }
}

function installRelease() {
  if (!release.value || locked.value || !releaseReady.value || releaseMigrationPrereqBlocked.value || releaseMigrationUnavailable.value) return
  const expected = release.value.savedMigration
  const choice = expected === undefined ? undefined : { expected, selected: releaseMigration.value }
  const action: Mutation = { kind: 'install', release: release.value, choice }
  release.value = undefined
  void run(action)
}

function installPrereqs() {
  void run({ kind: 'install-prereqs' })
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
    <NAlert v-if="olderPanel" type="info">
      {{ t('updates.olderPanel') }}
      <div><NButton text size="small" :disabled="routingDraft || scheduleDraft" @click="reloadPanel">{{ t('updates.reload') }}</NButton></div>
    </NAlert>
    <p v-else-if="!status" class="muted">{{ t(readFailed ? 'updates.readFailed' : 'updates.loading') }}</p>
    <div v-else :class="{ 'update-body': mode !== 'unavailable' || !!status.job }">
      <NAlert v-if="mode === 'recovery'" type="warning" role="alert" :title="t('updates.packageRecoveryTitle')">
        <div v-if="status.job?.state === 'failed'">{{ t('updates.packageRecoveryFailed', { version: status.job.target }) }}</div>
        <div>{{ t('updates.packageRecoveryHint') }}</div>
        <NSpace align="center" size="small" class="job-actions">
          <a :href="recoveryUrl" target="_blank" rel="noreferrer">{{ t('updates.packageRecoveryGuide') }}</a>
          <NButton v-if="status.job" text size="small" @click="toggleLog">
            {{ t(logOpen ? 'updates.hideLog' : 'updates.viewLog') }}
          </NButton>
        </NSpace>
      </NAlert>
      <NAlert
        v-else-if="mode === 'migration-preference-error'"
        type="error"
        role="alert"
        :title="t('updates.migrationPreferenceErrorTitle')"
      >
        <div>{{ t('updates.migrationPreferenceErrorHint') }}</div>
        <NSpace v-if="status.job" align="center" size="small" class="job-actions">
          <NButton text size="small" @click="toggleLog">
            {{ t(logOpen ? 'updates.hideLog' : 'updates.viewLog') }}
          </NButton>
        </NSpace>
      </NAlert>
      <template v-else>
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

        <NAlert v-if="status.job" :type="status.job.state === 'failed' ? 'error' : status.job.state === 'success' ? 'success' : 'info'">
          {{ jobMessage ? t(jobMessage.key, jobMessage.params) : '' }}
          <NSpace align="center" size="small" class="job-actions">
            <NButton v-if="status.job.state === 'success' && !status.demo" text size="small" :disabled="routingDraft || scheduleDraft" @click="reloadPanel">{{ t('updates.reload') }}</NButton>
            <NButton text size="small" @click="toggleLog">
              {{ t(logOpen ? 'updates.hideLog' : 'updates.viewLog') }}
            </NButton>
          </NSpace>
        </NAlert>
      </template>

      <div v-if="status.job && logOpen" class="installer-log">
        <div class="installer-log-header">
          <span v-if="installerLog?.truncated" class="muted">{{ t('updates.logTruncated') }}</span>
          <span v-else />
          <NSpace size="small">
            <NButton size="tiny" :loading="logLoading" @click="fetchLog()">{{ t('updates.logRefresh') }}</NButton>
            <NButton size="tiny" :disabled="!installerLog?.available || !installerLog.content.trim()" @click="copyLog">{{ t('updates.logCopy') }}</NButton>
          </NSpace>
        </div>
        <p v-if="logLoading && !installerLog" class="muted installer-log-note">{{ t('updates.logLoading') }}</p>
        <div v-else-if="logError" class="installer-log-note">
          <span class="muted">{{ t('updates.logError') }}</span>
          <NButton text size="small" @click="fetchLog()">{{ t('updates.logRetry') }}</NButton>
        </div>
        <p v-else-if="!installerLog?.available || !installerLog.content.trim()" class="muted installer-log-note">{{ t('updates.logEmpty') }}</p>
        <pre v-else class="installer-log-pre">{{ installerLog.content }}</pre>
      </div>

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
          <NAlert v-if="savedMigration && prereqIssue && prereqIssue !== 'loading'" type="warning">
            <div class="prereq-alert-body">
              <div>{{ prereqMessage }}</div>
              <div v-if="prereqsInstallError" class="prereq-error">{{ prereqsInstallError }}</div>
              <div v-if="prereqIssue === 'missing-packages' && entwarePrereqs?.can_install">
                <NButton size="small" type="primary" :loading="busy === 'install-prereqs'" :disabled="locked" @click="installPrereqs">
                  {{ t('updates.installPrereqs') }}
                </NButton>
              </div>
              <div v-else-if="prereqIssue === 'probe-failed'">
                <NButton size="small" :loading="prereqsLoading" :disabled="locked" @click="fetchEntwarePrereqs">
                  {{ t('updates.retryPrereqs') }}
                </NButton>
              </div>
            </div>
          </NAlert>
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
        <NAlert v-if="releaseMigrationPrereqBlocked" type="warning">
          <div class="prereq-alert-body">
            <div>{{ prereqMessage }}</div>
            <div v-if="prereqsInstallError" class="prereq-error">{{ prereqsInstallError }}</div>
            <div v-if="prereqIssue === 'missing-packages' && entwarePrereqs?.can_install">
              <NButton size="small" type="primary" :loading="busy === 'install-prereqs'" :disabled="locked" @click="installPrereqs">
                {{ t('updates.installPrereqs') }}
              </NButton>
            </div>
            <div v-else-if="prereqIssue === 'probe-failed'">
              <NButton size="small" :loading="prereqsLoading" :disabled="locked" @click="fetchEntwarePrereqs">
                {{ t('updates.retryPrereqs') }}
              </NButton>
            </div>
          </div>
        </NAlert>
        <NAlert v-else-if="releaseMigrationUnavailable" type="warning">{{ t('updates.packageUnavailable') }}</NAlert>
        <NAlert v-else-if="!releaseReady" type="warning">
          {{ t(routingDraft ? 'updates.unsavedRouting' : 'updates.stateChanged') }}
        </NAlert>
        <NSpace justify="end">
          <NButton @click="release = undefined">{{ t('common.cancel') }}</NButton>
          <NButton type="primary" attr-type="submit" :disabled="locked || !releaseReady || releaseMigrationPrereqBlocked || releaseMigrationUnavailable">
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
.job-actions {
  margin-top: 6px;
}
.installer-log {
  border: 1px solid var(--line);
  border-radius: 8px;
  overflow: hidden;
}
.installer-log-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 10px;
  border-bottom: 1px solid var(--line);
  font-size: 12px;
}
.installer-log-note {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 0;
  padding: 10px 12px;
  font-size: 13px;
}
.installer-log-pre {
  margin: 0;
  padding: 10px 12px;
  max-height: 280px;
  overflow: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  line-height: 1.45;
  white-space: pre-wrap;
  word-break: break-word;
}
.prereq-alert-body {
  display: grid;
  gap: 8px;
}
.prereq-error {
  color: var(--error, #d03050);
  font-size: 13px;
}
</style>
