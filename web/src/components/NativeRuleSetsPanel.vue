<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { NAlert, NButton, NInput, NModal, NRadioButton, NRadioGroup, NSelect, useDialog, useMessage } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { api } from '../api'
import { ApiError } from '../apiError'
import { saveDownload } from '../utils/download'
import { routerTimestamp } from '../composables/useRouterTimestamp'
import { groupKey } from '../domain/groups'
import {
  acceptsNativeRuleSets, addNativeRuleSet, GeoSiteRequestStale, geoSiteTagsKey, maxNativeRuleSets,
  removeNativeRuleSet, replaceNativeRuleSet, setNativeRuleSetGroups, withCurrentGeoSiteRequest,
} from '../domain/nativeRuleSets'
import { panelTokenRefusal, store, targetLabel } from '../composables/store'
import type { NativeRuleSet, NativeRuleSetStatus } from '../types'

const props = defineProps<{ demo?: boolean }>()
const { t, locale } = useI18n()
const dialog = useDialog()
const message = useMessage()
const show = ref(false)
const unsupported = ref(false)
const draft = computed(() => store.state.config)
const applied = computed(() => store.applied.value?.native_rule_sets ?? [])
const draftSets = computed(() => draft.value?.native_rule_sets ?? [])
const full = computed(() => draftSets.value.length >= maxNativeRuleSets)
const statuses = shallowRef(new Map<string, NativeRuleSetStatus>())
const statusError = ref('')

type Action = {
  kind: 'stage' | 'refresh' | 'download'
  id?: string
  digest?: string
  geoSiteCurrent?: () => boolean
  run: (token?: string) => Promise<void>
}
const retry = shallowRef<Action>()
const busy = shallowRef<Action>()
const available = computed(() => api.nativeRuleSetsAvailable && !props.demo && !unsupported.value)
const locked = computed(() => !!retry.value || !!busy.value || store.state.applying || store.state.tokenRequired)
const recoveryRequired = computed(() => applied.value.some(({ id }) => statuses.value.get(id)?.recovery_required))
const refreshBlocked = computed(() => store.dirty.value || recoveryRequired.value)
const token = ref('')
const error = ref('')

// Keep applied-only rows visible until Apply so their YAML backups still have a download.
const rows = computed(() => {
  const saved = new Map(applied.value.map(source => [source.id, source]))
  const result = draftSets.value.map(source => {
    const previous = saved.get(source.id)
    saved.delete(source.id)
    return { source, applied: previous, inDraft: true, status: statuses.value.get(source.id) }
  })
  for (const source of saved.values()) result.push({ source, applied: source, inDraft: false, status: statuses.value.get(source.id) })
  return result
})

const choices = computed(() => (draft.value?.groups ?? []).flatMap((group, index) => {
  if (!acceptsNativeRuleSets(group) || store.scopeGroupState(group.name)) return []
  const label = `${index + 1}. ${group.name} — ${targetLabel(group.target)}`
  return [{ group, value: groupKey(group), label: group.disabled ? t('groups.disabledChoice', { name: label }) : label }]
}))

function selectedGroups(values: string[]) {
  const keys = new Set(values)
  return new Set(choices.value.filter(choice => keys.has(choice.value)).map(choice => choice.group))
}
function attached(id: string) {
  return choices.value.filter(({ group }) => group.native_rule_sets?.includes(id)).map(({ value }) => value)
}
function attachedNames(id: string, active = false) {
  return ((active ? store.applied.value : draft.value)?.groups ?? [])
    .filter(group => group.native_rule_sets?.includes(id)).map(group => group.name).join(', ')
}
function attach(id: string, values: string[]) {
  if (draft.value && !locked.value) setNativeRuleSetGroups(draft.value, id, selectedGroups(values))
}

const editor = shallowRef<'add' | { mode: 'restore' | 'replace'; source: NativeRuleSet }>()
const restoring = computed(() => editor.value && editor.value !== 'add' && editor.value.mode === 'restore' ? editor.value.source : undefined)
const replacing = computed(() => editor.value && editor.value !== 'add' && editor.value.mode === 'replace' ? editor.value.source : undefined)
const editorTitle = computed(() => restoring.value ? 'nativeSRS.restore' : replacing.value ? 'nativeSRS.replaceSource' : 'nativeSRS.add')
const kind = ref<'file' | 'url'>('file')
const name = ref('')
const url = ref('')
const file = shallowRef<File>()
const pendingImport = shallowRef<File>()
const importedFileName = ref('')
const digest = ref('')
const newGroups = ref<string[]>([])
const nameValid = computed(() => !!name.value.trim() && [...name.value.trim()].length <= 64)
const sourceInput = computed(() => kind.value === 'file' ? file.value : restoring.value ? restoring.value.url : url.value.trim())
const replacementStale = computed(() => !!replacing.value && !draftSets.value.includes(replacing.value))
const canSave = computed(() => !!draft.value && !!digest.value && nameValid.value && !locked.value &&
  (replacing.value ? !replacementStale.value : !full.value))

watch(kind, () => { file.value = undefined; importedFileName.value = '' }, { flush: 'sync' })
watch([file, url, kind], () => { digest.value = ''; error.value = '' }, { flush: 'sync' })
watch(draft, () => { newGroups.value = [] })
watch(replacementStale, stale => { if (stale) cancelToken() })
let geoSiteRestoreContext = 0
watch([draft, () => draft.value?.geosite_url], () => {
  geoSiteRestoreContext++
  if (retry.value?.geoSiteCurrent && !retry.value.geoSiteCurrent()) staleGeoSiteRestore()
}, { flush: 'sync' })

function edit(next?: typeof editor.value, input?: File) {
  editor.value = next
  kind.value = !input && replacing.value?.url ? 'url' : 'file'
  name.value = replacing.value?.name ?? ''
  url.value = replacing.value?.url ?? ''
  file.value = input
  importedFileName.value = input?.name ?? ''
  digest.value = ''
  newGroups.value = []
  error.value = ''
}

function openImport(input?: File) {
  if (!available.value || locked.value) return
  show.value = true
  pendingImport.value = input
  if (!full.value) edit('add', input)
}

defineExpose({ available, openImport })

function cancelToken() {
  retry.value = undefined
  token.value = ''
  error.value = ''
}

function staleGeoSiteRestore() {
  cancelToken()
  error.value = t('geoSite.stale')
}

function authorize() {
  const credential = token.value.trim()
  if (retry.value && credential) return run(retry.value, credential)
}

// Retry only the refused operation, never create a new management session.
async function run(action: Action, credential?: string) {
  if (busy.value || !show.value) return
  if (action.geoSiteCurrent && !action.geoSiteCurrent()) {
    staleGeoSiteRestore()
    return
  }
  if ((action.kind === 'refresh' && refreshBlocked.value) || (action.kind === 'stage' && replacementStale.value)) {
    cancelToken()
    return
  }
  busy.value = action
  token.value = ''
  error.value = ''
  try {
    await action.run(credential)
    retry.value = undefined
  } catch (cause) {
    if (!show.value || (action.kind === 'stage' && replacementStale.value)) return
    if (cause instanceof GeoSiteRequestStale || (action.geoSiteCurrent && !action.geoSiteCurrent())) {
      staleGeoSiteRestore()
    } else if (panelTokenRefusal(cause)) {
      retry.value = action
      if (credential) error.value = t('nativeSRS.tokenRejected')
    } else {
      retry.value = undefined
      const detail = (cause as Error).message
      const safe = credential ? detail.replaceAll(credential, '[redacted]') : detail
      if (action.kind === 'stage') error.value = safe
      else message.error(safe)
    }
  } finally {
    busy.value = undefined
  }
}

function prepare() {
  const restore = restoring.value
  const supplied = sourceInput.value
  if (!supplied || locked.value || replacementStale.value) return
  if (typeof supplied === 'string') {
    let address: URL | undefined
    try { address = new URL(supplied) } catch { /* Report invalid input below. */ }
    if (address?.protocol !== 'https:' || address.username || address.password) {
      error.value = t('nativeSRS.invalidURL')
      return
    }
  }
  const initiatingDraft = draft.value
  const selectionURL = restore?.url
  const currentEditor = editor.value
  const context = geoSiteRestoreContext
  const geoSiteCurrent = restore?.geosite_tags ? () => show.value && editor.value === currentEditor &&
    context === geoSiteRestoreContext && !store.groupRenameLocked.value &&
    draft.value === initiatingDraft && draft.value?.geosite_url === selectionURL &&
    restore.url === selectionURL && !!draft.value?.native_rule_sets?.includes(restore) : undefined
  function useDigest({ digest: staged }: { digest: string }) {
    if (!show.value) return
    if (!restore) digest.value = staged
    else if (staged === restore.digest) {
      edit()
      message.success(t('nativeSRS.restored'))
    } else error.value = t('nativeSRS.restoreMismatch')
  }
  return run({ kind: 'stage', geoSiteCurrent, async run(credential) {
    const request = () => typeof supplied === 'string' && restore?.geosite_tags
      ? api.stageGeoSite(supplied, geoSiteTagsKey(restore.geosite_tags.split(',')).split(','), credential)
      : api.stageNativeRuleSet(typeof supplied === 'string' ? { url: supplied } : supplied, credential)
    if (geoSiteCurrent) await withCurrentGeoSiteRequest(geoSiteCurrent, request, useDigest)
    else useDigest(await request())
  } })
}

function save() {
  if (!draft.value || !canSave.value) return
  const source = { name: name.value.trim(), digest: digest.value, ...(kind.value === 'url' ? { url: url.value.trim() } : {}) }
  if (replacing.value) {
    if (!replaceNativeRuleSet(draft.value, replacing.value, source)) return
  } else addNativeRuleSet(draft.value, source, selectedGroups(newGroups.value))
  pendingImport.value = undefined
  edit()
  message.success(t('nativeSRS.staged'))
}

function remove(source: NativeRuleSet) {
  const current = draft.value
  dialog.warning({
    title: t('nativeSRS.remove'),
    content: t('nativeSRS.removeNote', { name: source.name }),
    positiveText: t('common.delete'), negativeText: t('common.cancel'),
    onPositiveClick: () => {
      if (current && current === draft.value && !locked.value) removeNativeRuleSet(current, source.id)
    },
  })
}

function refresh(source: NativeRuleSet) {
  return run({ kind: 'refresh', id: source.id, async run(credential) {
    try {
      if (await store.refreshNativeRuleSet(source.id, credential) && show.value) {
        message.info(t('nativeSRS.refreshRequested'))
      }
    } finally {
      void loadStatus()
    }
  } })
}

async function retryApply() {
  if (!recoveryRequired.value || store.dirty.value || locked.value) return
  try {
    await store.apply()
    message.success(t('shell.applied'))
  } catch (cause) {
    if (store.state.tokenRequired) show.value = false
    else message.error((cause as Error).message, { duration: 10000, closable: true })
  } finally {
    void loadStatus()
  }
}

function backup(source: NativeRuleSet) {
  const { id, digest } = source
  return run({ kind: 'download', id, digest, async run(credential) {
    const blob = await api.nativeRuleSetBlob(digest, credential)
    if (show.value) saveDownload(blob, `${digest}.srs`)
  } })
}

let checking = false
let timer: ReturnType<typeof setInterval> | undefined
async function loadStatus() {
  if (!show.value || checking || unsupported.value || props.demo) return
  checking = true
  try {
    const result = await api.nativeRuleSetStatuses()
    statuses.value = new Map(result.map(status => [status.id, status]))
    statusError.value = ''
  } catch (cause) {
    if (cause instanceof ApiError && (cause.status === 404 || cause.status === 501)) unsupported.value = true
    else statusError.value = (cause as Error).message
  } finally {
    checking = false
  }
}

watch(show, opened => {
  clearInterval(timer)
  if (opened) {
    void loadStatus()
    timer = setInterval(loadStatus, 5000)
  } else {
    pendingImport.value = undefined
    edit()
    cancelToken()
  }
})
watch(() => store.state.saved, () => { void loadStatus() })
onBeforeUnmount(() => { show.value = false; clearInterval(timer) })

function localTime(seconds: number) {
  return routerTimestamp(seconds * 1000, 'datetime', locale.value)
}
</script>

<template>
  <NButton :disabled="!available" data-testid="native-rule-sets" @click="show = true">
    {{ t('nativeSRS.title') }}
  </NButton>
  <NModal v-model:show="show" preset="card" :title="t('nativeSRS.title')" style="width: min(720px, 94vw)"
    :mask-closable="!busy" :close-on-esc="!busy" :closable="!busy">
    <div class="native-content" :aria-busy="!!busy">
      <NAlert v-if="unsupported" type="info">{{ t('nativeSRS.unavailable') }}</NAlert>
      <template v-else>
        <p class="muted">{{ t('nativeSRS.intro') }}</p>
        <NAlert v-if="recoveryRequired" type="warning" role="status">
          {{ t(store.dirty.value ? 'nativeSRS.recoverDraft' : 'nativeSRS.recoverApplied') }}
        </NAlert>
        <p v-if="store.dirty.value && applied.some(source => source.url)" class="muted" role="status">
          {{ t('nativeSRS.refreshDirty') }}
        </p>
        <form v-if="retry" class="native-form" @submit.prevent="authorize">
          <label>{{ t('login.token') }}
            <NInput v-model:value="token" type="password" :input-props="{ autocomplete: 'off' }" :disabled="!!busy" autofocus />
          </label>
          <p class="muted">{{ t('nativeSRS.tokenHint') }}</p>
          <div class="native-actions">
            <NButton type="primary" attr-type="submit" :loading="!!busy"
              :disabled="!!busy || !token.trim() || (retry.kind === 'refresh' && refreshBlocked)">{{ t('nativeSRS.continueWithToken') }}</NButton>
            <NButton :disabled="!!busy" @click="cancelToken">{{ t('common.cancel') }}</NButton>
          </div>
        </form>
        <form v-if="editor" v-show="!retry" class="native-form" @submit.prevent="digest && !restoring ? save() : prepare()">
          <h3>{{ t(editorTitle) }}</h3>
          <NAlert v-if="replacementStale" type="warning" role="status">{{ t('nativeSRS.replacementStale') }}</NAlert>
          <template v-if="restoring">
            <p>{{ t('nativeSRS.restoreNote', { name: restoring.name }) }}</p>
            <code class="mono">{{ restoring.digest }}</code>
          </template>
          <NRadioGroup v-if="!restoring || restoring.url" v-model:value="kind" :disabled="locked" :aria-label="t('resources.source')">
            <NRadioButton value="file">{{ t('nativeSRS.file') }}</NRadioButton>
            <NRadioButton value="url">{{ t('nativeSRS.url') }}</NRadioButton>
          </NRadioGroup>
          <label v-if="kind === 'file'">{{ t(importedFileName ? 'nativeSRS.chooseAnotherFile' : 'nativeSRS.fileLabel') }}
            <input type="file" accept=".srs" :disabled="locked" data-testid="native-srs-file"
              @change="file = ($event.target as HTMLInputElement).files?.[0]; importedFileName = ''">
          </label>
          <p v-if="importedFileName && kind === 'file'" class="muted">{{ t('nativeSRS.selectedFile', { name: importedFileName }) }}</p>
          <p v-else-if="kind === 'url' && restoring" class="mono">{{ restoring.url }}</p>
          <label v-else-if="kind === 'url'">{{ t('nativeSRS.urlLabel') }}
            <input v-model.trim="url" type="url" :disabled="locked" placeholder="https://…/rules.srs" autocomplete="off" spellcheck="false" data-testid="native-srs-url">
          </label>
          <p v-if="kind === 'url'" class="muted">{{ t('nativeSRS.urlNote') }}</p>
          <template v-if="digest && !restoring">
            <NAlert type="success" role="status" data-testid="native-srs-validated">
              {{ t('nativeSRS.validated') }} <code class="mono">{{ digest }}</code>
            </NAlert>
            <label>{{ t('nativeSRS.name') }}
              <NInput v-model:value="name" :disabled="locked" :status="name && !nameValid ? 'error' : undefined" />
            </label>
            <p v-if="name && !nameValid" class="muted">{{ t('resources.nameLimit') }}</p>
            <template v-if="!replacing">
              <label>{{ t('nativeSRS.groups') }}
                <NSelect v-model:value="newGroups" :options="choices" multiple filterable
                  :disabled="locked || !choices.length" :placeholder="t('nativeSRS.chooseGroups')" :aria-label="t('nativeSRS.groups')" />
              </label>
              <p v-if="!choices.length" class="muted">{{ t('nativeSRS.noGroups') }}</p>
            </template>
          </template>
          <div class="native-actions">
            <NButton v-if="digest && !restoring" type="primary" attr-type="submit" :disabled="!canSave">
              {{ t('features.toDraft') }}
            </NButton>
            <NButton v-else type="primary" attr-type="submit" :loading="busy?.kind === 'stage'"
              :disabled="locked || !sourceInput || replacementStale">
              {{ t(restoring ? (kind === 'url' ? 'nativeSRS.restoreURL' : 'nativeSRS.restoreFile') : 'nativeSRS.validate') }}
            </NButton>
            <NButton :disabled="locked" @click="edit()">{{ t('common.cancel') }}</NButton>
          </div>
        </form>
        <NAlert v-if="error" type="error" role="alert">{{ error }}</NAlert>
        <template v-if="!editor">
          <div class="native-actions">
            <NButton v-if="recoveryRequired && !store.dirty.value" type="primary" :disabled="locked" :loading="store.state.applying" @click="retryApply">
              {{ t('common.apply') }}
            </NButton>
            <NButton :type="recoveryRequired ? 'default' : 'primary'" :disabled="locked || full" @click="edit('add', pendingImport)">{{ t('nativeSRS.add') }}</NButton>
          </div>
          <p v-if="full" class="muted">{{ t('nativeSRS.limit', { n: maxNativeRuleSets }) }}</p>
          <p v-if="pendingImport" class="muted">
            {{ t(full ? 'nativeSRS.chooseReplacement' : 'nativeSRS.selectedFile', { name: pendingImport.name }) }}
          </p>
          <NAlert v-if="statusError" type="warning" role="status">{{ t('nativeSRS.statusError', { error: statusError }) }}</NAlert>
          <p v-if="!rows.length" class="muted">{{ t('nativeSRS.empty') }}</p>
          <ul v-else class="native-list">
            <li v-for="row in rows" :key="row.source.id" class="native-row">
              <div class="native-actions">
                <strong>{{ row.source.name }}</strong>
                <span v-if="!row.inDraft" class="pill warn">{{ t('nativeSRS.removedInDraft') }}</span>
                <span v-else-if="!row.applied || row.applied.name !== row.source.name || row.applied.digest !== row.source.digest || row.applied.url !== row.source.url" class="pill dim">{{ t('nativeSRS.inDraft') }}</span>
              </div>
              <p v-if="row.source.geosite_tags">{{ row.source.geosite_tags.split(',').join(', ') }}</p>
              <p v-if="row.source.url" class="mono muted">{{ row.source.url }}</p>
              <p v-else class="muted">{{ t('nativeSRS.uploadedFile') }}</p>
              <template v-if="row.applied">
                <template v-if="row.status">
                  <p v-if="row.status.active_digest">{{ t('nativeSRS.active') }} <code class="mono">{{ row.status.active_digest }}</code></p>
                  <p v-else class="muted">{{ t('nativeSRS.inactive') }}</p>
                  <p v-if="row.status.active_digest && row.status.active_rule_count !== undefined" class="muted">
                    {{ t('nativeSRS.activeRuleCount', { n: row.status.active_rule_count }) }}
                  </p>
                  <p v-if="row.status.active_at" class="muted native-time">{{ t('nativeSRS.activeAt', { time: localTime(row.status.active_at) }) }}</p>
                  <p v-if="row.status.checked_at" class="muted native-time">{{ t('nativeSRS.checkedAt', { time: localTime(row.status.checked_at) }) }}</p>
                  <NAlert v-if="row.status.pending_digest" type="warning" role="status">
                    {{ t('nativeSRS.pending') }} <code class="mono">{{ row.status.pending_digest }}</code>
                  </NAlert>
                  <NAlert v-if="row.status.error" type="error" role="alert">
                    {{ row.status.error }}
                    <p v-if="row.applied.geosite_tags && attachedNames(row.applied.id, true)">
                      {{ t('geoSite.appliedGroups', { names: attachedNames(row.applied.id, true) }) }}
                    </p>
                  </NAlert>
                </template>
                <p v-else-if="!statusError" class="muted" role="status">{{ t('nativeSRS.readingStatus') }}</p>
              </template>
              <p v-if="row.inDraft && row.source.geosite_tags">{{ attachedNames(row.source.id) }}</p>
              <label v-else-if="row.inDraft">{{ t('nativeSRS.groups') }}
                <NSelect :value="attached(row.source.id)" :options="choices" multiple filterable
                  :disabled="locked || !choices.length" :placeholder="t('nativeSRS.chooseGroups')"
                  :aria-label="t('nativeSRS.groupsFor', { name: row.source.name })" @update:value="attach(row.source.id, $event)" />
              </label>
              <p v-if="row.inDraft && !choices.length" class="muted">{{ t('nativeSRS.noGroups') }}</p>
              <div class="native-actions">
                <NButton v-if="row.applied?.url" size="small" :disabled="locked || refreshBlocked"
                  :loading="busy?.kind === 'refresh' && busy.id === row.source.id" @click="row.applied && refresh(row.applied)">
                  {{ t('nativeSRS.refresh') }}
                </NButton>
                <NButton v-if="row.applied" size="small" :disabled="locked"
                  :loading="busy?.kind === 'download' && busy.id === row.source.id && busy.digest === row.applied.digest" @click="row.applied && backup(row.applied)">
                  {{ t('nativeSRS.download') }}
                </NButton>
                <NButton v-if="row.inDraft && row.source.digest !== row.applied?.digest" size="small" :disabled="locked"
                  :loading="busy?.kind === 'download' && busy.id === row.source.id && busy.digest === row.source.digest" @click="backup(row.source)">
                  {{ t('nativeSRS.downloadDraft') }}
                </NButton>
                <NButton v-if="row.inDraft && !row.source.geosite_tags" size="small" :disabled="locked" @click="edit({ mode: 'replace', source: row.source }, pendingImport)">{{ t('nativeSRS.replaceSource') }}</NButton>
                <NButton v-if="row.inDraft" size="small" :disabled="locked" @click="edit({ mode: 'restore', source: row.source })">{{ t('nativeSRS.restore') }}</NButton>
                <NButton v-if="row.inDraft && !row.source.geosite_tags" size="small" quaternary type="error" :disabled="locked" @click="remove(row.source)">{{ t('common.delete') }}</NButton>
              </div>
            </li>
          </ul>
        </template>
      </template>
    </div>
  </NModal>
</template>

<style scoped>
.native-content, .native-form, .native-row, label { display: grid; min-width: 0; }
.native-content, .native-form { gap: 14px; }
.native-row { gap: 8px; }
label { gap: 5px; }
p, h3, .native-list { margin: 0; }
p { text-wrap: pretty; }
h3 { font-size: 16px; text-wrap: balance; }
.native-list { list-style: none; padding: 0; }
.native-row { border-top: 1px solid var(--line); padding: 14px 0; }
.native-row:last-child { padding-bottom: 0; }
.native-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.native-time { font-variant-numeric: tabular-nums; }
.native-content { overflow-wrap: anywhere; }
code { color: var(--text); }
input {
  width: 100%; min-width: 0; min-height: 36px;
  padding: 7px 9px;
  border: 1px solid var(--line); border-radius: 6px;
  color: var(--text); background: var(--card);
}
@media (pointer: coarse) {
  .native-actions :deep(.n-button), input { min-height: 44px; }
}
</style>
