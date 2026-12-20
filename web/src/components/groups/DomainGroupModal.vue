<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { NAlert, NButton, NCheckbox, NInput, NModal, NSelect, NTabPane, NTabs } from 'naive-ui'
import { api } from '../../api'
import { selectableTargets, store } from '../../composables/store'
import { isGeo } from '../../domain/activation'
import { acceptsFakeIP, inspectFakeIPGroup } from '../../domain/fakeIP'
import { groupKey } from '../../domain/groups'
import {
  acceptsNativeRuleSets,
  geoSiteSelectionForGroup,
  geoSiteTagsKey,
  matchingGeoSiteSource,
  maxNativeRuleSets,
  setGeoSiteSelection,
  validGeoSiteCatalogURL,
  withCurrentGeoSiteRequest,
} from '../../domain/nativeRuleSets'
import type { Group } from '../../types'
import { useGeoSiteAction, type GeoSiteCatalog } from './useGeoSiteAction'

const props = defineProps<{
  groups: Group[]
  available: boolean
  catalog?: GeoSiteCatalog
}>()

const emit = defineEmits<{
  'update:catalog': [catalog: GeoSiteCatalog]
  created: [group: Group]
  expand: [key: string]
}>()

const { t } = useI18n()
const geoSite = useGeoSiteAction()

const show = ref(false)
const editorTab = ref<'group' | 'geosite'>('group')
const stale = ref(false)
const editedGroup = ref<Group>()
const groupName = ref('')
const groupOriginalName = ref('')
const groupFakeIP = ref(false)
const groupTarget = ref('direct')
const groupNativeSets = ref<string[]>([])
const geoSiteTags = ref<string[]>([])
const geoSiteStatus = ref('')

const geoSiteDraft = computed(() => store.state.config)
const geoSiteURL = computed(() => geoSiteDraft.value?.geosite_url ?? '')
const ordinarySRSOptions = computed(() =>
  (store.state.config?.native_rule_sets ?? [])
    .filter(source => !source.geosite_tags)
    .map(source => ({ label: source.name, value: source.id })),
)

const groupFieldsLocked = computed(() => geoSite.locked.value || stale.value)
const groupEditorTargets = computed(() =>
  selectableTargets(undefined, !geoSiteTags.value.length && !groupNativeSets.value.length),
)
const groupCandidate = computed<Group>(() => ({
  ...(editedGroup.value ?? { name: groupName.value.trim(), target: groupTarget.value, entries: [] }),
  fake_ip: groupFakeIP.value,
}))
const offersNativeSets = computed(() =>
  props.available && !isGeo(groupCandidate.value) &&
  !store.scopeGroupState(groupCandidate.value.name) &&
  acceptsNativeRuleSets({ ...groupCandidate.value, fake_ip: false }, geoSiteDraft.value?.openwrt_scope?.group),
)
const canEditNativeSets = computed(() =>
  offersNativeSets.value &&
  acceptsNativeRuleSets(groupCandidate.value, geoSiteDraft.value?.openwrt_scope?.group),
)
const hasNativeSelection = computed(() =>
  offersNativeSets.value
    ? groupNativeSets.value.length > 0 || geoSiteTags.value.length > 0
    : !!editedGroup.value?.native_rule_sets?.length,
)
const conflictingGroupSelectors = computed(() => groupFakeIP.value && hasNativeSelection.value)

// Inspect the modal's pending selection without mutating the shared draft.
const fakeIPGroup = computed(() => {
  const group = editedGroup.value
  return group && (offersNativeSets.value ? { ...group, native_rule_sets: undefined } : group)
})
const showFakeIP = computed(() => {
  const group = fakeIPGroup.value
  return group && (group.fake_ip || acceptsFakeIP(group))
})
const editedFakeIP = computed(() => {
  const group = fakeIPGroup.value
  const config = store.state.config
  return group && config ? inspectFakeIPGroup(group, config) : undefined
})
const fakeIPIssue = computed(() => (hasNativeSelection.value ? 'group' : editedFakeIP.value?.problem))
const fakeIPDisabled = computed(() =>
  groupFieldsLocked.value || (!groupFakeIP.value &&
    (!!fakeIPIssue.value || !fakeIPGroup.value || !acceptsFakeIP(fakeIPGroup.value))),
)

const geoSiteOptions = computed(() => {
  const available = props.catalog?.url === geoSiteURL.value ? props.catalog.tags : undefined
  const known = new Set(available)
  return [...new Set([...geoSiteTags.value, ...(available ?? [])])].map(tag => ({
    value: tag,
    label: available && !known.has(tag) ? t('geoSite.missing', { tag }) : tag,
  }))
})

watch([geoSiteDraft, geoSiteURL], ([draft, url], [previousDraft, previousURL]) => {
  if (draft !== previousDraft || url !== previousURL) {
    if (show.value) stale.value = true
  }
  if (url !== previousURL) geoSiteTags.value = []
  geoSite.invalidate()
}, { flush: 'sync' })

watch(show, (open) => {
  if (!open) geoSite.cancelRetry()
})

// Runtime warnings describe the applied group, even after its draft selection changes.
watch([show, groupOriginalName, store.applied], ([open, name, applied]) => {
  geoSiteStatus.value = ''
  if (!open || !name || !props.available) return
  const active = geoSiteSelectionForGroup(applied, name)
  if (!active) return
  void api.nativeRuleSetStatuses().then(statuses => {
    if (show.value && groupOriginalName.value === name && store.applied.value === applied) {
      geoSiteStatus.value = statuses.find(item => item.id === active.id)?.error ?? ''
    }
  }).catch(() => {})
})

function open(group: Group | undefined, defaultTarget: string) {
  const config = geoSiteDraft.value
  if (!config || store.groupRenameLocked.value || geoSite.busy.value) return
  const source = config.native_rule_sets?.find(item => item.geosite_tags && group?.native_rule_sets?.includes(item.id))
  stale.value = false
  editedGroup.value = group
  editorTab.value = 'group'
  groupNativeSets.value = ordinarySRSOptions.value
    .filter(option => group?.native_rule_sets?.includes(option.value))
    .map(option => option.value)
  groupName.value = group?.name ?? t('groups.newGroup')
  groupOriginalName.value = group?.name ?? ''
  groupFakeIP.value = !!group?.fake_ip
  groupTarget.value = group?.target ?? defaultTarget
  geoSiteTags.value = source && source.url === geoSiteURL.value ? source.geosite_tags?.split(',') ?? [] : []
  geoSite.error.value = ''
  geoSiteStatus.value = ''
  geoSite.retry.value = undefined
  geoSite.token.value = ''
  show.value = true
}

function loadGeoSiteCategories() {
  const url = geoSiteURL.value
  const current = () => show.value && !stale.value && canEditNativeSets.value && geoSiteURL.value === url
  if (!url || geoSite.locked.value || !current()) return
  if (!validGeoSiteCatalogURL(url)) {
    geoSite.error.value = t('nativeSRS.invalidURL')
    return
  }
  return geoSite.start(current, (matches, token) =>
    withCurrentGeoSiteRequest(matches, () => api.geoSiteTags(url, token), ({ tags }) => {
      emit('update:catalog', { url, tags })
    }),
  )
}

function submit() {
  if (geoSite.retry.value) return geoSite.authorize()
  return save()
}

function save() {
  const config = geoSiteDraft.value
  const group = editedGroup.value
  const name = groupName.value.trim()
  const url = geoSiteURL.value
  if (!config || !name || groupFieldsLocked.value || conflictingGroupSelectors.value ||
      (group && !props.groups.includes(group))) return
  const editSelectors = offersNativeSets.value
  const tags = editSelectors ? geoSiteTagsKey(geoSiteTags.value) : ''
  if (tags && (!url || !canEditNativeSets.value)) return
  const sets = config.native_rule_sets ?? []
  const previous = sets.find(item => item.geosite_tags && group?.native_rule_sets?.includes(item.id))
  const shared = tags && matchingGeoSiteSource(config, url, tags)
  const previousShared = previous && props.groups.some(item => item !== group && item.native_rule_sets?.includes(previous.id))
  const growing = tags && !shared && (!previous || previousShared)
  if (growing && sets.length >= maxNativeRuleSets) {
    geoSite.error.value = t('nativeSRS.limit', { n: maxNativeRuleSets })
    return
  }
  const commit = (digest?: string) => {
    if (store.state.config !== config || !show.value || stale.value ||
        (group && (!props.groups.includes(group) || store.renameGroup(group, name) === false))) return
    const saved = group ?? { name, target: groupTarget.value, entries: [] }
    if (!group) emit('created', saved)
    // The stored group is a reactive proxy after insertion.
    const current = group ?? props.groups.at(-1)!
    if (!groupFakeIP.value) delete current.fake_ip
    if (editSelectors) {
      const ordinary = groupNativeSets.value.filter(id => config.native_rule_sets?.some(item => item.id === id && !item.geosite_tags))
      if (ordinary.length) current.native_rule_sets = ordinary
      else delete current.native_rule_sets
      if (tags || previous) {
        setGeoSiteSelection(config, current, digest ? { name: 'GeoSite', url, geosite_tags: tags, digest } : undefined)
      }
    }
    if (groupFakeIP.value) current.fake_ip = true
    if (!group) emit('expand', groupKey(current))
    show.value = false
  }
  if (!tags || shared) {
    commit(shared ? shared.digest : undefined)
    return
  }
  return geoSite.start(
    () => show.value && !stale.value && canEditNativeSets.value &&
      (!group || props.groups.includes(group)) && geoSiteURL.value === url,
    (current, token) => withCurrentGeoSiteRequest(
      current,
      () => api.stageGeoSite(url, tags.split(','), token),
      ({ digest }) => commit(digest),
    ),
  )
}

defineExpose({ open, busy: geoSite.busy, locked: geoSite.locked })
</script>

<template>
  <NModal v-model:show="show" preset="card" class="group-editor"
    :mask-closable="!geoSite.busy.value" :close-on-esc="!geoSite.busy.value" :closable="!geoSite.busy.value"
    :title="t(editedGroup ? 'domains.editGroup' : 'groups.newGroup')"
    :aria-label="t(editedGroup ? 'domains.editGroup' : 'groups.newGroup')">
    <form class="group-editor-form" @submit.prevent="submit">
      <NTabs v-model:value="editorTab" type="line">
        <NTabPane name="group" :tab="t('groups.colGroup')">
          <div class="group-editor-form">
            <div>
              <label for="group-name">{{ t('groups.colGroup') }}</label>
              <NInput v-model:value="groupName" :input-props="{ id: 'group-name', required: true }" :disabled="groupFieldsLocked" />
            </div>
            <div v-if="!editedGroup">
              <label>{{ t('groups.colTarget') }}
                <NSelect v-model:value="groupTarget" :options="groupEditorTargets" :aria-label="t('groups.colTarget')" :disabled="groupFieldsLocked" />
              </label>
            </div>
            <div v-if="showFakeIP">
              <NCheckbox v-model:checked="groupFakeIP" :disabled="fakeIPDisabled" :aria-disabled="fakeIPDisabled"
                aria-describedby="group-fake-ip-hint">{{ t('groups.fakeIPEnable') }}</NCheckbox>
              <div id="group-fake-ip-hint" class="muted">
                <p v-if="fakeIPIssue !== 'group'">{{ t('groups.fakeIPHint') }}</p>
                <p v-if="!fakeIPIssue">{{ t('groups.fakeIPProblem.platform') }}</p>
                <p v-if="groupFakeIP && !fakeIPIssue && !editedFakeIP?.names.length">{{ t('groups.fakeIPInactiveHint') }}</p>
                <p v-if="fakeIPIssue" :role="groupFakeIP ? 'alert' : undefined">{{ t(`groups.fakeIPProblem.${fakeIPIssue}`) }}
                  <template v-if="groupFakeIP"> {{ t('groups.fakeIPTurnOff') }}</template>
                </p>
              </div>
            </div>
            <div v-if="offersNativeSets && ordinarySRSOptions.length">
              <label>{{ t('nativeSRS.title') }}
                <NSelect v-model:value="groupNativeSets" :options="ordinarySRSOptions" multiple filterable
                  :aria-label="t('nativeSRS.title')" :disabled="groupFieldsLocked || !canEditNativeSets" />
              </label>
              <p v-if="groupFakeIP && fakeIPIssue !== 'group'" class="muted">
                {{ t('groups.fakeIPProblem.group') }} {{ t('groups.fakeIPTurnOff') }}
              </p>
            </div>
          </div>
        </NTabPane>
        <NTabPane v-if="offersNativeSets" name="geosite" tab="GeoSite">
          <div class="group-editor-form">
            <NAlert v-if="groupFakeIP" type="info">
              {{ t('groups.fakeIPProblem.group') }}
              <NButton text @click="editorTab = 'group'">{{ t('groups.colGroup') }}</NButton>
            </NAlert>
            <NAlert v-if="geoSiteStatus" type="warning" role="status">
              {{ t('geoSite.appliedWarning', { error: geoSiteStatus }) }}
            </NAlert>
            <p v-if="!geoSiteURL" class="muted">{{ t('geoSite.noSource') }}</p>
            <template v-else>
              <p class="geo-site-address"><span class="muted">{{ t('geoSite.source') }}:</span> {{ geoSiteURL }}</p>
              <div>
                <NButton :disabled="groupFieldsLocked || !canEditNativeSets" @click="loadGeoSiteCategories">
                  {{ t(catalog?.url === geoSiteURL ? 'geoSite.reload' : 'geoSite.load') }}
                </NButton>
              </div>
              <label v-if="geoSiteOptions.length && !stale">{{ t('geoSite.categories') }}
                <NSelect v-model:value="geoSiteTags" :options="geoSiteOptions" multiple filterable
                  :aria-label="t('geoSite.categories')" :max-selected-count="32" :disabled="groupFieldsLocked || !canEditNativeSets" />
              </label>
              <p v-if="geoSiteOptions.length" class="muted">{{ t('geoSite.limit') }} {{ t('geoSite.pending') }}</p>
            </template>
          </div>
        </NTabPane>
      </NTabs>
      <NAlert v-if="stale || geoSite.error.value" type="error" role="alert">
        {{ stale ? t('geoSite.stale') : geoSite.error.value }}
      </NAlert>
      <template v-if="geoSite.retry.value">
        <label>{{ t('login.token') }}
          <NInput v-model:value="geoSite.token.value" type="password" :input-props="{ autocomplete: 'off' }" :disabled="geoSite.busy.value" />
        </label>
        <div class="group-editor-actions">
          <NButton :disabled="geoSite.busy.value" @click="geoSite.cancelRetry">{{ t('common.cancel') }}</NButton>
          <NButton type="primary" attr-type="submit" :disabled="!geoSite.token.value.trim() || geoSite.busy.value" :loading="geoSite.busy.value">{{ t('nativeSRS.continueWithToken') }}</NButton>
        </div>
      </template>
      <div v-else class="group-editor-actions">
        <NButton :disabled="geoSite.busy.value" @click="show = false">{{ t('common.cancel') }}</NButton>
        <NButton type="primary" attr-type="submit" :loading="geoSite.busy.value"
          :disabled="!groupName.trim() || groupFieldsLocked || conflictingGroupSelectors">
          {{ t('ui.saveDraft') }}
        </NButton>
      </div>
    </form>
  </NModal>
</template>

<style scoped>
:global(.n-modal.group-editor) { width: min(520px, calc(100vw - 24px)); }
.group-editor-form { display: grid; gap: 16px; }
.group-editor-form label { display: block; margin-bottom: 4px; }
.group-editor-form p { margin: 4px 0 0; }
.group-editor-actions { display: flex; justify-content: flex-end; flex-wrap: wrap; gap: 8px; }
.geo-site-address { overflow-wrap: anywhere; }
</style>
