<script setup lang="ts">
import { computed, h, ref, reactive, shallowRef, watch, onMounted, onUnmounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { RouterLink } from 'vue-router'
import {
  NCheckbox,
  NButton,
  NDataTable,
  NInput,
  NSelect,
  NTabs,
  NTab,
  NTabPane,
  NAlert,
  NSwitch,
  NModal,
  useDialog,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { ListChecks, Plus, Trash2, Search, Globe, RefreshCw, Tags } from '@lucide/vue'
import { panelTokenRefusal, store, targets, targetLabel, selectableTargets } from '../composables/store'
import {
  acceptsNativeRuleSets, geoSiteCatalogInUse, GeoSiteRequestStale, geoSiteSelectionForGroup, geoSiteTagsKey,
  matchingGeoSiteSource, maxNativeRuleSets, pruneUnusedGeoSite, setGeoSiteCatalogURL, setGeoSiteSelection,
  validGeoSiteCatalogURL, withCurrentGeoSiteRequest,
} from '../domain/nativeRuleSets'
import type { Group, DomainStatus, GeoBuiltin } from '../types'
import { countries, flag } from '../utils/countries'
import { categoryOptions, hasCategoryDatabase } from '../domain/geoip'
import DomainEntries from '../components/DomainEntries.vue'
import NativeRuleSetsPanel from '../components/NativeRuleSetsPanel.vue'
import ResourceExchangePanel from '../components/ResourceExchangePanel.vue'
import SelectorEntries from '../components/SelectorEntries.vue'
import GroupPriority from '../components/GroupPriority.vue'
import { api } from '../api'
import { canonicalEntry, dropRemoved, entryIdentity, geoIdentity, geoInactive, groupDisabledEntryKeys, isGeo, ruleActive, ruleTotal, setGroupEnabled, showGroupRuleCount } from '../domain/activation'
import { groupKey, changeGroupTargets, groupAllowsTarget, groupDNSMode, isUdpPortGroup, setGroupTarget, udpPortsFromText } from '../domain/groups'
import PresetServer from '../components/PresetServer.vue'
import { acceptsFakeIP, inspectFakeIPGroup } from '../domain/fakeIP'
const scopeSettings = { name: 'settings', query: { section: 'network' }, hash: '#openwrt-scope-settings' }
const interceptionSettings = { name: 'settings', query: { section: 'network' }, hash: '#interception-settings' }
const domainStatus = ref<DomainStatus | null>(null)
const nativeRuleSetsPanel = ref<InstanceType<typeof NativeRuleSetsPanel>>()
const domainError = ref('')
const previews = reactive(new Map<Group, DomainStatus>())
const refreshing = reactive(new Set<Group>())
let timer: ReturnType<typeof setInterval> | undefined
async function loadDomains() {
  try {
    domainStatus.value = await api.domains()
    domainError.value = ''
  } catch (e) {
    domainError.value = (e as Error).message
  }
}
// Built-in category labels for the category selector; custom labels can be typed.
const builtins = ref<GeoBuiltin[]>([])
onMounted(() => {
  void loadDomains()
  api.catalog().then((c) => (builtins.value = c.geoip ?? [])).catch(() => {})
  timer = setInterval(loadDomains, 3000)
})
onUnmounted(() => clearInterval(timer))
watch(
  () => store.state.saved,
  () => {
    previews.clear()
    void loadDomains()
  },
)
// Compare against the saved group to keep draft resolution isolated from applied state.
function isPreview(g: Group) {
  return !store.applied.value?.groups?.some(
    (s: Group) => JSON.stringify(s) === JSON.stringify(g),
  )
}
function showsGroupDNS(g: Group) {
  return groupDNSMode(g, !!store.scopeGroupState(g.name)) === 'regular'
}

// Resolve at most 100 names per request; merge preview batches separately from live data.
async function refresh(g: Group, names?: string[]) {
  if (isUdpPortGroup(g) || !showsGroupDNS(g)) return
  if (g.disabled || (g.preset && isPreview(g))) {
    domainError.value = t('features.presetApplyFirst')
    return
  }
  const off = groupDisabledEntryKeys(g)
  const wanted = names ?? g.entries.flatMap(entry => {
    const canonical = canonicalEntry(entry)
    return canonical.type === 'domain_suffix' && !off.has(entryIdentity(canonical)) ? [canonical.value] : []
  })
  if (!wanted.length) return
  refreshing.add(g)
  domainError.value = ''
  try {
    const preview = isPreview(g)
    for (let i = 0; i < wanted.length; i += 100) {
      const result = await api.resolveDomains(wanted.slice(i, i + 100), preview)
      if (!showsGroupDNS(g)) return
      if (preview) {
        const records = new Map(
          (previews.get(g)?.records ?? []).map((r) => [r.name, r]),
        )
        for (const r of result.records) records.set(r.name, r)
        previews.set(g, { ...result, records: [...records.values()] })
      } else domainStatus.value = result
    }
  } catch (e) {
    if (showsGroupDNS(g)) domainError.value = (e as Error).message
  } finally {
    refreshing.delete(g)
  }
}
const dialog = useDialog()
const message = useMessage()
const { t } = useI18n()
const search = ref('')
const tab = ref('all')
const expanded = ref<string[]>([])

const groups = computed(() => store.state.config!.groups!)
const missingAppliedScopeGroup = computed(() => {
  const name = store.applied.value?.openwrt_scope?.group
  return name && !groups.value.some(group => group.name === name) ? name : undefined
})

function scopeBadge(group: Group) {
  const state = store.scopeGroupState(group.name)
  return state && t(`openwrtScope.groupBadge.${state}`)
}
const tproxy = computed(() => store.state.config?.intercept.mode === 'tproxy')

// Filter groups by all targets, one connection, direct routing, or blocking.
const tabs = computed(() => [
  { label: t('groups.all'), value: 'all' },
  ...targets.value,
])

// Country and category selectors share one table: both match IP databases.
const isCountry = (g: Group) => g.countries !== undefined || g.categories !== undefined
const categoryChoices = computed(() => categoryOptions(builtins.value, groups.value))
const noCategoryDB = computed(
  () => groups.value.some((g) => !g.disabled && (g.categories ?? []).some((label) => !(g.disabled_categories ?? []).some((flag) => geoIdentity(flag) === geoIdentity(label)))) && !hasCategoryDatabase(store.state.config!.geoip.databases, builtins.value),
)

const filtered = computed(() => {
  const q = search.value.trim().toLowerCase()
  return groups.value
    .map((g) => ({ g, key: groupKey(g) }))
    .filter(({ g }) => tab.value === 'all' || g.target === tab.value)
    .filter(
      ({ g }) =>
        !q ||
        g.name.toLowerCase().includes(q) ||
        g.entries.some((e) => e.toLowerCase().includes(q)) ||
        g.udp_ports?.some((port) => port.includes(q)) ||
        (g.countries ?? []).some((c) => c.toLowerCase() === q) ||
        (g.categories ?? []).some((c) => c.toLowerCase().includes(q)),
    )
})
const rows = computed(() => filtered.value.filter(({ g }) => !isCountry(g) && !isUdpPortGroup(g)))
const udpRows = computed(() => filtered.value.filter(({ g }) => isUdpPortGroup(g)))
const countryRows = computed(() =>
  filtered.value.filter(({ g }) => isCountry(g) && !isUdpPortGroup(g)),
)

const selected = ref(new Set<string>())
const newTarget = ref<string | null>(null)
const selectedGroups = computed(() =>
  groups.value.filter((g) => selected.value.has(groupKey(g))),
)
const bulkTargets = computed(() =>
  selectableTargets(undefined, !selectedGroups.value.some(group => group.native_rule_sets?.length))
    .filter(({ value, disabled }) => disabled || selectedGroups.value.every(group => groupAllowsTarget(group, value))),
)
const allowedBulkTargets = computed(() => bulkTargets.value.filter(choice => !choice.disabled).map(choice => choice.value))
const canSaveBulk = computed(() => newTarget.value !== null && allowedBulkTargets.value.includes(newTarget.value))
watch(canSaveBulk, canSave => {
  if (!canSave) newTarget.value = null
})
const hiddenSelected = computed(
  () =>
    selectedGroups.value.filter((g) => !filtered.value.some((r) => r.g === g))
      .length,
)
watch(
  groups,
  () => {
    const alive = new Set(groups.value.map(groupKey))
    selected.value = new Set([...selected.value].filter((k) => alive.has(k)))
  },
  { deep: true },
)
function selectGroup(g: Group, checked: boolean) {
  const next = new Set(selected.value)
  if (checked) next.add(groupKey(g))
  else next.delete(groupKey(g))
  selected.value = next
}
const allVisible = computed(
  () =>
    filtered.value.length > 0 &&
    filtered.value.every((r) => selected.value.has(r.key)),
)
function selectVisible(checked: boolean) {
  for (const { g } of filtered.value) selectGroup(g, checked)
}
// Change all selected draft groups, including selections hidden by the current filter.
function saveBulk() {
  if (!newTarget.value || !selectedGroups.value.length || !canSaveBulk.value) return
  changeGroupTargets(
    groups.value,
    selected.value,
    newTarget.value,
    allowedBulkTargets.value,
  )
  selected.value = new Set()
  newTarget.value = null
}
const selectionColumn = () => ({
  title: '',
  key: 'selected',
  width: 44,
  render: ({ g }: { g: Group }) =>
    h(NCheckbox, {
      checked: selected.value.has(groupKey(g)),
      'aria-label': g.name,
      'onUpdate:checked': (v: boolean) => selectGroup(g, v),
    }),
})

const entryTotals = computed(() => {
  let total = 0
  let active = 0
  for (const group of groups.value) {
    if (isGeo(group)) continue
    total += ruleTotal(group)
    active += ruleActive(group)
  }
  return { total, active }
})

function allowedTarget(preferred?: string, tunnel = false) {
  const choices = selectableTargets()
  if (preferred && preferred !== 'all' && choices.some((choice) => choice.value === preferred)) return preferred
  const tunnelChoice = choices.find((choice) => choice.value !== 'direct' && choice.value !== 'block')
  if (tunnel && tunnelChoice) return tunnelChoice.value
  return choices[0]?.value ?? 'direct'
}

// Reveal the new draft group if the current filters would hide it.
function appendGroup(group: Group) {
  groups.value.push(group)
  search.value = ''
  if (tab.value !== 'all') tab.value = group.target
}

const groupEditor = ref(false)
const groupEditorTab = ref<'group' | 'geosite'>('group')
const groupEditorStale = ref(false)
const groupNativeSets = ref<string[]>([])
const ordinarySRSOptions = computed(() => (store.state.config?.native_rule_sets ?? [])
  .filter(source => !source.geosite_tags)
  .map(source => ({ label: source.name, value: source.id })))
const editedGroup = ref<Group>()
const groupName = ref('')
const groupOriginalName = ref('')
const groupFakeIP = ref(false)
const groupTarget = ref('direct')
const geoSiteDraft = computed(() => store.state.config)
const geoSiteURL = computed(() => geoSiteDraft.value?.geosite_url ?? '')
const geoSiteAvailable = computed(() => api.nativeRuleSetsAvailable && !domainStatus.value?.demo)
const geoSiteSourceEditor = ref(false)
const geoSiteSourceStale = ref(false)
const geoSiteSourceInput = ref('')
const pendingGeoSiteURL = computed(() => geoSiteSourceInput.value.trim())
const geoSiteSourceInUse = computed(() => !!geoSiteDraft.value && geoSiteCatalogInUse(geoSiteDraft.value))
const geoSiteSourcePreviewed = ref(false)
const geoSiteTags = ref<string[]>([])
const geoSiteCatalog = shallowRef<{ url: string; tags: string[] }>()
const geoSiteError = ref('')
const geoSiteStatus = ref('')
const geoSiteBusy = ref(false)
const geoSiteToken = ref('')
type GeoSiteAction = { current: () => boolean; run: (current: () => boolean, token?: string) => Promise<void> }
const geoSiteRetry = shallowRef<GeoSiteAction>()
const geoSiteLocked = computed(() => geoSiteBusy.value || !!geoSiteRetry.value || store.groupRenameLocked.value)
const groupFieldsLocked = computed(() => geoSiteLocked.value || groupEditorStale.value)
const sourceEditable = computed(() => !geoSiteSourceStale.value && !geoSiteSourceInUse.value && !store.groupRenameLocked.value)
const sourceReady = computed(() => sourceEditable.value && !geoSiteLocked.value && geoSiteSourcePreviewed.value &&
  geoSiteCatalog.value?.url === pendingGeoSiteURL.value && pendingGeoSiteURL.value !== geoSiteURL.value)
const groupEditorTargets = computed(() => selectableTargets(undefined, !geoSiteTags.value.length && !groupNativeSets.value.length))
const groupCandidate = computed<Group>(() => ({
  ...(editedGroup.value ?? { name: groupName.value.trim(), target: groupTarget.value, entries: [] }),
  fake_ip: groupFakeIP.value,
}))
const offersNativeSets = computed(() => geoSiteAvailable.value && !isCountry(groupCandidate.value) &&
  !store.scopeGroupState(groupCandidate.value.name) &&
  acceptsNativeRuleSets({ ...groupCandidate.value, fake_ip: false }, geoSiteDraft.value?.openwrt_scope?.group))
const canEditNativeSets = computed(() => offersNativeSets.value &&
  acceptsNativeRuleSets(groupCandidate.value, geoSiteDraft.value?.openwrt_scope?.group))
const hasNativeSelection = computed(() => offersNativeSets.value
  ? groupNativeSets.value.length > 0 || geoSiteTags.value.length > 0
  : !!editedGroup.value?.native_rule_sets?.length)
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
const fakeIPIssue = computed(() => hasNativeSelection.value ? 'group' : editedFakeIP.value?.problem)
const fakeIPDisabled = computed(() => groupFieldsLocked.value || (!groupFakeIP.value &&
  (!!fakeIPIssue.value || !fakeIPGroup.value || !acceptsFakeIP(fakeIPGroup.value))))
const fakeIPBadges = computed(() => {
  const badges = new Map<Group, string>()
  const config = store.state.config
  if (!config) return badges
  for (const group of config.groups ?? []) {
    if (!group.fake_ip) continue
    const { names, problem } = inspectFakeIPGroup(group, config)
    badges.set(group, t(problem ? 'groups.fakeIPInvalid' : names.length ? 'groups.fakeIP' : 'groups.fakeIPInactive'))
  }
  return badges
})
const geoSiteOptions = computed(() => {
  const available = geoSiteCatalog.value?.url === geoSiteURL.value ? geoSiteCatalog.value.tags : undefined
  const known = new Set(available)
  return [...new Set([...geoSiteTags.value, ...(available ?? [])])].map(tag => ({
    value: tag, label: available && !known.has(tag) ? t('geoSite.missing', { tag }) : tag,
  }))
})

let geoSiteContext = 0
watch([geoSiteDraft, geoSiteURL, pendingGeoSiteURL], ([draft, url], [previousDraft, previousURL]) => {
  geoSiteContext++
  geoSiteSourcePreviewed.value = false
  if (draft !== previousDraft || url !== previousURL) {
    if (groupEditor.value) groupEditorStale.value = true
    if (geoSiteSourceEditor.value) geoSiteSourceStale.value = true
  }
  if (url !== previousURL) {
    geoSiteCatalog.value = undefined
    geoSiteTags.value = []
  }
  if (geoSiteRetry.value && !geoSiteRetry.value.current()) {
    cancelGeoSiteRetry()
    geoSiteError.value = t('geoSite.stale')
  } else if (!geoSiteBusy.value) geoSiteError.value = ''
}, { flush: 'sync' })
onUnmounted(() => { geoSiteContext++ })

// Runtime warnings describe the applied group, even after its draft selection changes.
watch([groupEditor, groupOriginalName, store.applied], ([open, name, applied]) => {
  geoSiteStatus.value = ''
  if (!open || !name || !geoSiteAvailable.value) return
  const active = geoSiteSelectionForGroup(applied, name)
  if (!active) return
  void api.nativeRuleSetStatuses().then(statuses => {
    if (groupEditor.value && groupOriginalName.value === name && store.applied.value === applied) {
      geoSiteStatus.value = statuses.find(item => item.id === active.id)?.error ?? ''
    }
  }).catch(() => {})
})

function addGroup() {
  editDomainGroup()
}

function editGroup(group: Group) {
  if (isUdpPortGroup(group)) return editUdpGroup(group)
  return editDomainGroup(group)
}

function editDomainGroup(group?: Group) {
  const config = geoSiteDraft.value
  if (!config || store.groupRenameLocked.value || geoSiteBusy.value) return
  const source = config.native_rule_sets?.find(item => item.geosite_tags && group?.native_rule_sets?.includes(item.id))
  groupEditorStale.value = false
  editedGroup.value = group
  groupEditorTab.value = 'group'
  groupNativeSets.value = ordinarySRSOptions.value.filter(option => group?.native_rule_sets?.includes(option.value)).map(option => option.value)
  groupName.value = group?.name ?? t('groups.newGroup')
  groupOriginalName.value = group?.name ?? ''
  groupFakeIP.value = !!group?.fake_ip
  groupTarget.value = group?.target ?? allowedTarget(tab.value)
  geoSiteTags.value = source && source.url === geoSiteURL.value ? source.geosite_tags?.split(',') ?? [] : []
  geoSiteError.value = ''
  geoSiteStatus.value = ''
  geoSiteRetry.value = undefined
  geoSiteToken.value = ''
  groupEditor.value = true
}

function openGeoSiteSource() {
  if (!geoSiteDraft.value || !geoSiteAvailable.value || geoSiteLocked.value) return
  geoSiteSourceStale.value = false
  geoSiteSourceInput.value = geoSiteURL.value
  geoSiteSourcePreviewed.value = false
  geoSiteError.value = ''
  geoSiteSourceEditor.value = true
}

function cancelGeoSiteRetry() {
  geoSiteRetry.value = undefined
  geoSiteToken.value = ''
  geoSiteError.value = ''
}

function startGeoSite(current: () => boolean, run: GeoSiteAction['run']) {
  const context = geoSiteContext
  return runGeoSite({ current: () => context === geoSiteContext && !store.groupRenameLocked.value && current(), run })
}

async function runGeoSite(action: GeoSiteAction, token?: string) {
  if (geoSiteBusy.value) return
  if (!action.current()) {
    cancelGeoSiteRetry()
    geoSiteError.value = t('geoSite.stale')
    return
  }
  geoSiteError.value = ''
  geoSiteBusy.value = true
  geoSiteToken.value = ''
  try {
    await action.run(action.current, token)
    geoSiteRetry.value = undefined
  } catch (error) {
    if (error instanceof GeoSiteRequestStale || !action.current()) {
      geoSiteRetry.value = undefined
      geoSiteError.value = t('geoSite.stale')
    } else if (panelTokenRefusal(error)) {
      geoSiteRetry.value = action
      if (token) geoSiteError.value = t('nativeSRS.tokenRejected')
    } else {
      geoSiteRetry.value = undefined
      const detail = (error as Error).message
      geoSiteError.value = token ? detail.replaceAll(token, '[redacted]') : detail
    }
  } finally { geoSiteBusy.value = false }
}

function loadGeoSiteCategories(preview = false) {
  const url = preview ? pendingGeoSiteURL.value : geoSiteURL.value
  const current = preview
    ? () => geoSiteSourceEditor.value && sourceEditable.value && pendingGeoSiteURL.value === url
    : () => groupEditor.value && !groupEditorStale.value && canEditNativeSets.value && geoSiteURL.value === url
  if (!url || geoSiteLocked.value || !current()) return
  if (!validGeoSiteCatalogURL(url)) {
    geoSiteError.value = t('nativeSRS.invalidURL')
    return
  }
  return startGeoSite(current, (matches, token) => withCurrentGeoSiteRequest(matches, () => api.geoSiteTags(url, token), ({ tags }) => {
    geoSiteCatalog.value = { url, tags }
    if (preview) geoSiteSourcePreviewed.value = true
  }))
}

function saveGeoSiteSource(remove = false) {
  const draft = geoSiteDraft.value
  if (!draft || geoSiteLocked.value || !sourceEditable.value || (!remove && !sourceReady.value)) return
  const cached = geoSiteCatalog.value
  const url = remove ? '' : pendingGeoSiteURL.value
  if (!setGeoSiteCatalogURL(draft, url)) return
  if (cached?.url === url) geoSiteCatalog.value = cached
  geoSiteSourceEditor.value = false
}

function authorizeGeoSite() {
  const token = geoSiteToken.value.trim()
  if (geoSiteRetry.value && token) return runGeoSite(geoSiteRetry.value, token)
}

function submitGeoSiteSource() {
  if (geoSiteRetry.value) return authorizeGeoSite()
  return sourceReady.value ? saveGeoSiteSource() : loadGeoSiteCategories(true)
}

watch([groupEditor, geoSiteSourceEditor], ([group, source]) => {
  if (!group && !source) cancelGeoSiteRetry()
})

function submitDomainGroup() {
  if (geoSiteRetry.value) return authorizeGeoSite()
  return saveDomainGroup()
}

function saveDomainGroup() {
  const config = geoSiteDraft.value
  const group = editedGroup.value
  const name = groupName.value.trim()
  const url = geoSiteURL.value
  if (!config || !name || groupFieldsLocked.value || conflictingGroupSelectors.value ||
      (group && !groups.value.includes(group))) return
  const editSelectors = offersNativeSets.value
  const tags = editSelectors ? geoSiteTagsKey(geoSiteTags.value) : ''
  if (tags && (!url || !canEditNativeSets.value)) return
  const sets = config.native_rule_sets ?? []
  const previous = sets.find(item => item.geosite_tags && group?.native_rule_sets?.includes(item.id))
  const shared = tags && matchingGeoSiteSource(config, url, tags)
  const previousShared = previous && groups.value.some(item => item !== group && item.native_rule_sets?.includes(previous.id))
  const growing = tags && !shared && (!previous || previousShared)
  if (growing && sets.length >= maxNativeRuleSets) {
    geoSiteError.value = t('nativeSRS.limit', { n: maxNativeRuleSets })
    return
  }
  const commit = (digest?: string) => {
    if (store.state.config !== config || !groupEditor.value || groupEditorStale.value ||
        (group && (!groups.value.includes(group) || store.renameGroup(group, name) === false))) return
    const saved = group ?? { name, target: groupTarget.value, entries: [] }
    if (!group) appendGroup(saved)
    // The stored group is a reactive proxy after insertion.
    const current = group ?? groups.value.at(-1)!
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
    if (!group) expanded.value = [groupKey(current)]
    groupEditor.value = false
  }
  if (!tags || shared) {
    commit(shared ? shared.digest : undefined)
    return
  }
  return startGeoSite(() => groupEditor.value && !groupEditorStale.value && canEditNativeSets.value &&
    (!group || groups.value.includes(group)) && geoSiteURL.value === url,
  (current, token) => withCurrentGeoSiteRequest(current, () => api.stageGeoSite(url, tags.split(','), token),
    ({ digest }) => commit(digest)))
}

const udpEditor = ref(false)
const udpGroup = ref<Group>()
const udpName = ref('')
const udpTarget = ref('direct')
const udpText = ref('')
const udpSubmitted = ref(false)
const udpFakeIP = ref(false)
const udpPorts = computed(() => udpPortsFromText(udpText.value))
const udpPortError = computed(() => udpSubmitted.value && !udpPorts.value)
const udpTargetOptions = computed(() =>
  selectableTargets(udpGroup.value?.target).filter(({ value }) => value !== 'block'),
)

function editUdpGroup(group?: Group & { udp_ports: [string, ...string[]] }) {
  udpGroup.value = group
  udpFakeIP.value = !!group?.fake_ip
  udpName.value = group?.name ?? t('groups.udpNew')
  udpTarget.value = group?.target ?? (udpTargetOptions.value.some(choice => choice.value === tab.value) ? tab.value : 'direct')
  udpText.value = group?.udp_ports.map(port => port.replace(/\p{White_Space}+/gu, '')).join('\n') ?? ''
  udpSubmitted.value = false
  udpEditor.value = true
}

function saveUdpGroup() {
  udpSubmitted.value = true
  const name = udpName.value.trim()
  const ports = udpPorts.value
  const group = udpGroup.value
  if (!name || !ports || !udpTargetOptions.value.some(choice => choice.value === udpTarget.value) || store.groupRenameLocked.value) return
  if (group) {
    if (!groups.value.includes(group) || store.renameGroup(group, name) === false) return
    group.udp_ports = ports
    group.target = udpTarget.value
    if (!udpFakeIP.value) delete group.fake_ip
  } else {
    appendGroup({
      name, target: udpTarget.value, entries: [], udp_ports: ports,
      ...(!tproxy.value && { disabled: true }),
    })
  }
  udpEditor.value = false
}

function groupSwitchLocked(group: Group) {
  return !!group.disabled && isUdpPortGroup(group) && !tproxy.value
}

function portsSummary(group: Group) {
  const ports = group.udp_ports!
  const shown = ports.slice(0, 3).join(', ')
  return ports.length > 3 ? t('groups.udpMore', { shown, n: ports.length - 3 }) : shown
}
// Default country routing sends everything except Russia to the first connection.
function addCountryGroup() {
  appendGroup({
    name: t('groups.exceptRussia'),
    target: allowedTarget(tab.value, true),
    entries: [],
    countries: ['RU'],
    except: true,
  })
}

// Category routing defaults to the lists of resources blocked in Russia.
function addCategoryGroup() {
  appendGroup({
    name: t('groups.blockedInRussia'),
    target: allowedTarget(tab.value, true),
    entries: [],
    categories: ['RU-BLOCKED', 'RU-BLOCKED-COMMUNITY', 'RE-FILTER'],
  })
}

function removeGroup(g: Group) {
  const draft = store.state.config
  const scopeState = store.scopeGroupState(g.name)
  dialog.warning({
    title: t('groups.deleteTitle'),
    content: scopeState === 'appliedOnly'
      ? t('openwrtScope.deleteAppliedGroup', { name: g.name })
      : scopeState
        ? t('openwrtScope.deleteGroup', { name: g.name })
        : isCountry(g) || isUdpPortGroup(g)
          ? t('groups.deleteCountry', { name: g.name })
          : t('groups.deleteText', { name: g.name, n: g.entries.length }),
    positiveText: t('common.delete'),
    negativeText: t('common.cancel'),
    onPositiveClick: () => {
      const currentGroups = draft?.groups
      const index = currentGroups?.indexOf(g) ?? -1
      if (!draft || draft !== store.state.config || !currentGroups || index < 0 || store.groupRenameLocked.value) {
        message.warning(t('groups.deleteStale'))
        return
      }
      currentGroups.splice(index, 1)
      pruneUnusedGeoSite(draft)
    },
  })
}

watch(search, (q) => {
  if (q.trim()) expanded.value = rows.value.map((r) => r.key)
})

const nameCell = (g: Group) =>
  h('div', { class: 'gname' }, [
    h('i', {
      class: ['tdot', g.target === 'block' ? 'block' : g.target === 'direct' ? 'direct' : 'tunnel'],
      title: targetLabel(g.target),
    }),
    h('div', { class: 'gname-text' }, [
      h(NButton, {
        text: true, strong: true, disabled: store.groupRenameLocked.value,
        onClick: () => editGroup(g),
      }, { default: () => g.name }),
      fakeIPBadges.value.has(g) ? h('span', { class: 'pill dim' }, fakeIPBadges.value.get(g)) : null,
      scopeBadge(g)
        ? h(RouterLink, { class: 'pill dim', to: scopeSettings }, { default: () => scopeBadge(g) })
        : null,
      g.disabled ? h('span', { class: 'pill dim' }, t('groups.groupOff')) : null,
      geoInactive(g) ? h('span', { class: 'pill dim' }, t('groups.inactive')) : null,
      g.native_rule_sets?.length ? h('span', { class: 'pill dim' }, t('nativeSRS.groupCount', { n: g.native_rule_sets.length })) : null,
    ]),
  ])
const targetCell = (g: Group) => {
  const target = h(NSelect, {
    value: g.target,
    options: groupTargetOptions(g),
    size: 'small',
    'onUpdate:value': (v: string) => setGroupTarget(g, v),
  })
  return g.preset ? h('div', [target, h(PresetServer, { group: g })]) : target
}
const groupTargetOptions = (g: Group) => selectableTargets(g.target, !g.native_rule_sets?.length)
  .filter(({ value, disabled }) => disabled || groupAllowsTarget(g, value))
const removeCell = (g: Group) =>
  h(
    NButton,
    {
      size: 'small',
      quaternary: true,
      type: 'error',
      title: t('groups.deleteGroup'),
      'aria-label': t('groups.deleteGroup'),
      onClick: () => removeGroup(g),
    },
    { icon: () => h(Trash2, { size: 15 }) },
  )

const countryOptions = computed(() =>
  countries.value.map((c) => ({
    label: `${flag(c.code)} ${c.name}`,
    value: c.code,
  })),
)
const modeOptions = computed(() => [
  { label: t('groups.onlyThese'), value: 'only' },
  { label: t('groups.allExcept'), value: 'except' },
] )
function setCountries(g: Group, values: string[]) {
  const next = values.length || !g.categories ? values : undefined
  g.disabled_countries = dropRemoved(g.disabled_countries, g.countries ?? [], next ?? [], geoIdentity)
  g.countries = next
}
function setCategories(g: Group, raw: string[]) {
  const labels = [...new Set(raw.map((item) => item.trim().toUpperCase()).filter(Boolean))]
  g.disabled_categories = dropRemoved(g.disabled_categories, g.categories ?? [], labels, geoIdentity)
  g.categories = labels.length ? labels : undefined
  if (!g.categories) g.countries ??= []
}
const switchColumn = () => ({
  title: t('groups.colOn'),
  key: 'enabled',
  width: 72,
  render: ({ g }: { g: Group }) => h(NSwitch, {
    size: 'small',
    value: !g.disabled,
    disabled: groupSwitchLocked(g),
    'aria-label': t('groups.toggleGroup', { name: g.name }),
    'onUpdate:value': (enabled: boolean) => setGroupEnabled(g, enabled),
    onClick: (event: Event) => event.stopPropagation(),
  }),
})

const countryColumns = computed<DataTableColumns<{ g: Group; key: string }>>(
  () => [
    selectionColumn(),
    switchColumn(),
    { type: 'expand', renderExpand: ({ g }) => h(SelectorEntries, { group: g }) },
    {
      title: t('groups.colGroup'),
      key: 'name',
      minWidth: 200,
      render: ({ g }) => nameCell(g),
    },
    {
      title: t('groups.colEntries'),
      key: 'active',
      width: 120,
      render: ({ g }) => h('span', { class: 'pill dim' }, t('groups.activeRules', { n: ruleActive(g), total: ruleTotal(g) })),
    },
    {
      title: t('groups.colRule'),
      key: 'mode',
      width: 190,
      render: ({ g }) =>
        h(NSelect, {
          value: g.except ? 'except' : 'only',
          options: modeOptions.value,
          size: 'small',
          'onUpdate:value': (v: string) =>
            (g.except = v === 'except' || undefined),
        }),
    },
    {
      title: t('groups.colCountries'),
      key: 'countries',
      minWidth: 260,
      render: ({ g }) =>
        h(NSelect, {
          value: g.countries,
          options: countryOptions.value,
          multiple: true,
          filterable: true,
          size: 'small',
          placeholder: t('groups.pickCountries'),
          status: g.countries?.length || g.categories?.length ? undefined : 'error',
          renderTag: ({ option, handleClose }) =>
            h('span', { class: ['cchip', { except: g.except }] }, [
              `${flag(String(option.value))} ${option.value}`,
              h(
                'button',
                {
                  class: 'cchip-x',
                  title: t('groups.removeCountry'),
                  'aria-label': t('groups.removeCountry'),
                  onClick: (e: Event) => {
                    e.stopPropagation()
                    handleClose()
                  },
                },
                '×',
              ),
            ]),
          'onUpdate:value': (v: string[]) => setCountries(g, v),
        }),
    },
    {
      title: t('groups.colCategories'),
      key: 'categories',
      minWidth: 220,
      render: ({ g }) =>
        h(NSelect, {
          value: g.categories ?? [],
          options: categoryChoices.value,
          multiple: true,
          filterable: true,
          tag: true,
          size: 'small',
          placeholder: t('groups.pickCategories'),
          'onUpdate:value': (v: string[]) => setCategories(g, v),
        }),
    },
    {
      title: t('groups.colTarget'),
      key: 'target',
      width: 230,
      render: ({ g }) => targetCell(g),
    },
    { title: '', key: 'actions', width: 56, render: ({ g }) => removeCell(g) },
  ],
)

const explicitColumns = (udp: boolean): DataTableColumns<{ g: Group; key: string }> => [
  selectionColumn(),
  switchColumn(),
  ...(udp ? [] : [{
    type: 'expand' as const,
    renderExpand: ({ g }: { g: Group }) =>
      h(DomainEntries, {
        group: g,
        status: isPreview(g) ? (previews.get(g) ?? null) : domainStatus.value,
        query: search.value,
        preview: isPreview(g),
        refreshing: refreshing.has(g),
        onRefresh: (names: string[]) => {
          void refresh(g, names)
        },
      }),
  }]),
  {
    title: t('groups.colGroup'),
    key: 'name',
    minWidth: 200,
    render: ({ g }) => nameCell(g),
  },
  {
    title: t(udp ? 'groups.udpPorts' : 'groups.colEntries'),
    key: 'count',
    ...(udp ? { minWidth: 170 } : { width: 120 }),
    render: ({ g }) => udp
      ? h('span', { class: 'udp-summary' }, portsSummary(g))
      : showGroupRuleCount(g)
        ? h('span', { class: 'pill dim' }, t('groups.activeRules', { n: ruleActive(g), total: ruleTotal(g) }))
        : h('span', { class: 'muted' }, '—'),
  },
  {
    title: t('groups.colTarget'),
    key: 'target',
    width: 230,
    render: ({ g }) => targetCell(g),
  },
  {
    title: '',
    key: 'actions',
    width: udp ? 56 : 92,
    render: ({ g }) =>
      h('div', { style: 'display:flex;gap:4px' }, [
        !udp && showsGroupDNS(g) && h(
          NButton,
          {
            size: 'small',
            quaternary: true,
            loading: refreshing.has(g),
            title: t('domains.refreshGroup'),
            'aria-label': `${t('domains.refreshGroup')}: ${g.name}`,
            onClick: () => refresh(g),
          },
          { icon: () => h(RefreshCw, { size: 15 }) },
        ),
        removeCell(g),
      ]),
  },
]
const columns = computed(() => explicitColumns(false))
const udpColumns = computed(() => explicitColumns(true))
</script>

<template>
  <div>
    <div class="page-head">
      <div>
        <h1><ListChecks :size="22" /> {{ t('nav.whitelist') }}</h1>
        <p>{{ t('groups.intro', { n: entryTotals.total, active: entryTotals.active }) }}</p>
      </div>
      <div class="head-actions">
        <GroupPriority :groups="groups" />
      </div>
    </div>

    <ResourceExchangePanel kind="groups" :native-import-available="nativeRuleSetsPanel?.available"
      @native-import="nativeRuleSetsPanel?.openImport($event)">
      <template #actions>
        <NButton :disabled="!geoSiteAvailable || geoSiteLocked" @click="openGeoSiteSource">
          {{ t('geoSite.source') }}
        </NButton>
        <NativeRuleSetsPanel ref="nativeRuleSetsPanel" :demo="domainStatus?.demo" />
      </template>
    </ResourceExchangePanel>

    <NModal v-model:show="geoSiteSourceEditor" preset="card" class="group-editor"
      :mask-closable="!geoSiteBusy" :close-on-esc="!geoSiteBusy" :closable="!geoSiteBusy"
      :title="t('geoSite.source')" :aria-label="t('geoSite.source')">
      <form class="group-editor-form" @submit.prevent="submitGeoSiteSource">
        <p>{{ t('geoSite.sourceIntro') }}</p>
        <div>
          <label for="geosite-source-url">{{ t('geoSite.url') }}</label>
          <NInput v-model:value="geoSiteSourceInput" :input-props="{ id: 'geosite-source-url', spellcheck: false, autocomplete: 'off' }"
            :disabled="!sourceEditable || !!geoSiteRetry" />
        </div>
        <NAlert v-if="geoSiteSourceInUse" type="info" role="status">{{ t('geoSite.sourceInUse') }}</NAlert>
        <NAlert v-if="geoSiteSourcePreviewed && geoSiteCatalog?.url === pendingGeoSiteURL" type="success" role="status">
          {{ t('geoSite.previewReady', { count: geoSiteCatalog.tags.length }) }}
        </NAlert>
        <NAlert v-if="geoSiteSourceStale || geoSiteError" type="warning" role="alert">
          {{ geoSiteSourceStale ? t('geoSite.stale') : geoSiteError }}
        </NAlert>
        <template v-if="geoSiteRetry">
          <label>{{ t('login.token') }}
            <NInput v-model:value="geoSiteToken" type="password" :input-props="{ autocomplete: 'off' }" :disabled="geoSiteBusy" />
          </label>
          <div class="group-editor-actions">
            <NButton :disabled="geoSiteBusy" @click="cancelGeoSiteRetry">{{ t('common.cancel') }}</NButton>
            <NButton type="primary" attr-type="submit" :disabled="!geoSiteToken.trim() || geoSiteBusy" :loading="geoSiteBusy">
              {{ t('nativeSRS.continueWithToken') }}
            </NButton>
          </div>
        </template>
        <div v-else class="group-editor-actions">
          <NButton v-if="geoSiteURL" type="error" quaternary :disabled="!sourceEditable || geoSiteLocked"
            @click="saveGeoSiteSource(true)">{{ t('geoSite.removeSource') }}</NButton>
          <NButton :disabled="geoSiteBusy" @click="geoSiteSourceEditor = false">{{ t('common.cancel') }}</NButton>
          <NButton :disabled="!pendingGeoSiteURL || !sourceEditable || geoSiteLocked" :loading="geoSiteBusy"
            @click="loadGeoSiteCategories(true)">{{ t('geoSite.previewSource') }}</NButton>
          <NButton type="primary" attr-type="submit" :disabled="!sourceReady">{{ t('ui.saveDraft') }}</NButton>
        </div>
      </form>
    </NModal>

    <NModal v-model:show="groupEditor" preset="card" class="group-editor"
      :mask-closable="!geoSiteBusy" :close-on-esc="!geoSiteBusy" :closable="!geoSiteBusy"
      :title="t(editedGroup ? 'domains.editGroup' : 'groups.newGroup')"
      :aria-label="t(editedGroup ? 'domains.editGroup' : 'groups.newGroup')">
      <form class="group-editor-form" @submit.prevent="submitDomainGroup">
        <NTabs v-model:value="groupEditorTab" type="line">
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
                <NButton text @click="groupEditorTab = 'group'">{{ t('groups.colGroup') }}</NButton>
              </NAlert>
              <NAlert v-if="geoSiteStatus" type="warning" role="status">
                {{ t('geoSite.appliedWarning', { error: geoSiteStatus }) }}
              </NAlert>
              <p v-if="!geoSiteURL" class="muted">{{ t('geoSite.noSource') }}</p>
              <template v-else>
                <p class="geo-site-address"><span class="muted">{{ t('geoSite.source') }}:</span> {{ geoSiteURL }}</p>
                <div>
                  <NButton :disabled="groupFieldsLocked || !canEditNativeSets" @click="loadGeoSiteCategories()">
                    {{ t(geoSiteCatalog?.url === geoSiteURL ? 'geoSite.reload' : 'geoSite.load') }}
                  </NButton>
                </div>
                <label v-if="geoSiteOptions.length && !groupEditorStale">{{ t('geoSite.categories') }}
                  <NSelect v-model:value="geoSiteTags" :options="geoSiteOptions" multiple filterable
                    :aria-label="t('geoSite.categories')" :max-selected-count="32" :disabled="groupFieldsLocked || !canEditNativeSets" />
                </label>
                <p v-if="geoSiteOptions.length" class="muted">{{ t('geoSite.limit') }} {{ t('geoSite.pending') }}</p>
              </template>
            </div>
          </NTabPane>
        </NTabs>
        <NAlert v-if="groupEditorStale || geoSiteError" type="error" role="alert">
          {{ groupEditorStale ? t('geoSite.stale') : geoSiteError }}
        </NAlert>
        <template v-if="geoSiteRetry">
          <label>{{ t('login.token') }}
            <NInput v-model:value="geoSiteToken" type="password" :input-props="{ autocomplete: 'off' }" :disabled="geoSiteBusy" />
          </label>
          <div class="group-editor-actions">
            <NButton :disabled="geoSiteBusy" @click="cancelGeoSiteRetry">{{ t('common.cancel') }}</NButton>
            <NButton type="primary" attr-type="submit" :disabled="!geoSiteToken.trim() || geoSiteBusy" :loading="geoSiteBusy">{{ t('nativeSRS.continueWithToken') }}</NButton>
          </div>
        </template>
        <div v-else class="group-editor-actions">
          <NButton :disabled="geoSiteBusy" @click="groupEditor = false">{{ t('common.cancel') }}</NButton>
          <NButton type="primary" attr-type="submit" :loading="geoSiteBusy"
            :disabled="!groupName.trim() || groupFieldsLocked || conflictingGroupSelectors">
            {{ t('ui.saveDraft') }}
          </NButton>
        </div>
      </form>
    </NModal>

    <NModal v-model:show="udpEditor" preset="card" class="group-editor"
      :title="t(udpGroup ? 'groups.udpEdit' : 'groups.udpAdd')" :aria-label="t(udpGroup ? 'groups.udpEdit' : 'groups.udpAdd')">
      <form class="group-editor-form" @submit.prevent="saveUdpGroup">
        <div>
          <label for="udp-group-name">{{ t('groups.colGroup') }}</label>
          <NInput v-model:value="udpName" :input-props="{ id: 'udp-group-name', required: true }" />
        </div>
        <div>
          <label for="udp-group-ports">{{ t('groups.udpPorts') }}</label>
          <NInput v-model:value="udpText" type="textarea" :status="udpPortError ? 'error' : undefined"
            :input-props="{ id: 'udp-group-ports', spellcheck: false, 'aria-required': true, 'aria-invalid': udpPortError, 'aria-describedby': udpPortError ? 'udp-ports-hint udp-ports-error' : 'udp-ports-hint' }" />
          <p id="udp-ports-hint" class="muted">{{ t('groups.udpInputHint') }}</p>
          <NAlert v-if="udpPortError" id="udp-ports-error" type="error" role="alert">{{ t('groups.udpInvalid') }}</NAlert>
        </div>
        <div>
          <label for="udp-group-target">{{ t('groups.colTarget') }}</label>
          <NSelect v-model:value="udpTarget" :options="udpTargetOptions" :input-props="{ id: 'udp-group-target' }" />
        </div>
        <div v-if="udpGroup?.fake_ip">
          <NCheckbox v-model:checked="udpFakeIP" :disabled="!udpFakeIP" aria-describedby="udp-fake-ip-hint">
            {{ t('groups.fakeIPEnable') }}
          </NCheckbox>
          <p id="udp-fake-ip-hint" class="muted">
            {{ t(udpGroup.disabled ? 'groups.fakeIPInactiveHint' : 'groups.fakeIPProblem.group') }}
            <template v-if="!udpGroup.disabled && udpFakeIP"> {{ t('groups.fakeIPTurnOff') }}</template>
          </p>
        </div>
        <p v-if="!tproxy && !udpGroup" class="muted">{{ t('groups.udpCreatedOff') }}</p>
        <div class="group-editor-actions">
          <NButton @click="udpEditor = false">{{ t('common.cancel') }}</NButton>
          <NButton type="primary" attr-type="submit" :disabled="!udpName.trim() || store.groupRenameLocked.value">
            {{ t('ui.saveDraft') }}
          </NButton>
        </div>
      </form>
    </NModal>

    <p v-if="missingAppliedScopeGroup" class="muted" role="status">
      {{ t('openwrtScope.appliedGroupMissing', { group: missingAppliedScopeGroup }) }}
      <RouterLink :to="scopeSettings">{{ t('openwrtScope.title') }}</RouterLink>
    </p>

    <p v-if="domainStatus?.demo" class="demo-note muted">
      {{ t('domains.demo') }}
      {{ t('nativeSRS.unavailable') }}
    </p>
    <NAlert
      v-if="domainError || domainStatus?.error"
      type="error"
      style="margin-bottom: 12px"
      >{{ domainError || domainStatus?.error }}</NAlert
    >
    <NAlert
      v-if="domainStatus?.limited"
      type="warning"
      style="margin-bottom: 12px"
      >{{ t('domains.limited') }}</NAlert
    >
    <p
      v-if="domainStatus?.application === 'files_written_reload_pending'"
      class="muted"
    >
      {{ t('domains.pending') }}
    </p>
    <NTabs
      class="target-tabs"
      v-model:value="tab"
      type="line"
      style="margin-bottom: 12px"
    >
      <NTab v-for="tb in tabs" :key="tb.value" :name="tb.value">
        {{ tb.label }}
        <span class="count">{{
          tb.value === 'all'
            ? groups.length
            : groups.filter((g) => g.target === tb.value).length
        }}</span>
      </NTab>
    </NTabs>

    <NSelect
      class="mobile-target-filter"
      v-model:value="tab"
      :options="tabs.map((tb) => ({ label: tb.label, value: tb.value }))"
      :aria-label="t('groups.colTarget')"
    />
    <NInput
      v-model:value="search"
      :placeholder="t('groups.search')"
      clearable
      style="margin-bottom: 12px"
    >
      <template #prefix><Search :size="16" /></template>
    </NInput>

    <div
      class="bulk-layout"
      :class="{ 'has-selection': selectedGroups.length }"
    >
      <div class="group-tables">
        <div class="selection-toolbar">
          <NCheckbox :checked="allVisible" @update:checked="selectVisible">{{
            t('ui.visible')
          }}</NCheckbox
          ><span v-if="selectedGroups.length" class="selection-summary"
            >{{ t('ui.selected', { n: selectedGroups.length }) }}
            <NButton text @click="selected = new Set()">{{
              t('ui.clear')
            }}</NButton></span
          ><small v-if="hiddenSelected" class="muted">{{
            t('ui.hidden', { n: hiddenSelected })
          }}</small>
        </div>
        <section
          v-for="section in [
            { id: 'domain', label: t('ui.domainGroups'), items: rows, columns },
            { id: 'udp', label: t('groups.udpPorts'), items: udpRows, columns: udpColumns },
            { id: 'geo', label: t('groups.byGeo'), items: countryRows, columns: countryColumns },
          ]"
          :key="section.id"
          class="rules-section"
          :aria-labelledby="`rules-${section.id}-heading`"
        >
          <div class="section-head">
            <h2 :id="`rules-${section.id}-heading`">{{ section.label }}</h2>
            <div class="section-actions">
              <template v-if="section.id === 'geo'">
                <NButton @click="addCountryGroup">
                  <template #icon><Globe :size="16" /></template>
                  {{ t('groups.byCountry') }}
                </NButton>
                <NButton @click="addCategoryGroup">
                  <template #icon><Tags :size="16" /></template>
                  {{ t('groups.byCategory') }}
                </NButton>
              </template>
              <NButton v-else-if="section.id === 'udp'" type="primary" :disabled="store.groupRenameLocked.value" @click="editUdpGroup()">
                <template #icon><Plus :size="16" /></template>
                {{ t('groups.udpAdd') }}
              </NButton>
              <NButton v-else type="primary" @click="addGroup">
                <template #icon><Plus :size="16" /></template>
                {{ t('groups.group') }}
              </NButton>
            </div>
          </div>
          <template v-if="section.id === 'geo'">
            <p class="section-note muted">{{ t('groups.countryIntro') }} {{ t('groups.countrySwitch') }}</p>
            <NAlert v-if="noCategoryDB && section.items.length" type="warning" class="cat-warn">
              {{ t('groups.noCategoryDB') }}
              <router-link to="/lists/geoip">{{ t('nav.geoip') }}</router-link>
            </NAlert>
          </template>
          <template v-else-if="section.id === 'udp'">
            <p class="section-note muted">{{ t('groups.udpIntro') }}</p>
            <p v-if="!tproxy" class="section-note muted">
              {{ t('groups.udpRequiresTProxy') }}
              <RouterLink :to="interceptionSettings">{{ t('settings.intercept') }}</RouterLink>
            </p>
          </template>
          <p v-if="!section.items.length" class="section-empty muted">
            {{ t(search.trim() || tab !== 'all' ? 'groups.noMatchingRules' : section.id === 'geo' ? 'groups.noGeoRules' : section.id === 'udp' ? 'groups.noUdpGroups' : 'groups.noDomainGroups') }}
          </p>
          <div v-if="section.items.length" class="desktop-groups">
            <NDataTable
              v-model:expanded-row-keys="expanded"
              :columns="section.columns"
              :data="section.items"
              :row-key="(r) => r.key"
              :bordered="false"
              :scroll-x="section.id === 'geo' ? 1040 : 600"
              size="small"
            />
          </div>
          <div v-if="section.items.length" class="mobile-groups">
            <article
              v-for="{ g, key } in section.items"
              :key="key"
              class="mobile-group"
            >
              <div class="mobile-group-head">
                <NSwitch size="small" :value="!g.disabled" :disabled="groupSwitchLocked(g)" :aria-label="t('groups.toggleGroup', { name: g.name })" @update:value="(v: boolean) => setGroupEnabled(g, v)" />
                <NCheckbox
                  :checked="selected.has(key)"
                  :aria-label="g.name"
                  @update:checked="(v) => selectGroup(g, v)"
                /><NButton
                  text
                  @click="
                    expanded = expanded.includes(key)
                      ? expanded.filter((k) => k !== key)
                      : [...expanded, key]
                  "
                  >{{ g.name }}</NButton
                ><small class="muted">
                  <template v-if="showGroupRuleCount(g)">{{ t('groups.activeRules', { n: ruleActive(g), total: ruleTotal(g) }) }} · </template>{{ targetLabel(g.target) }}
                  <template v-if="g.native_rule_sets?.length"> · {{ t('nativeSRS.groupCount', { n: g.native_rule_sets.length }) }}</template>
                  <template v-if="fakeIPBadges.has(g)"> · {{ fakeIPBadges.get(g) }}</template>
                </small>
              </div>
              <RouterLink v-if="scopeBadge(g)" class="pill dim mobile-scope-link" :to="scopeSettings">
                {{ scopeBadge(g) }}
              </RouterLink>
              <div v-if="expanded.includes(key)" class="mobile-group-body">
                <p v-if="g.disabled" class="muted">{{ t(isUdpPortGroup(g) ? 'groups.parentOffShort' : 'groups.parentOff') }}</p>
                <NSelect
                  :value="g.target"
                  :options="groupTargetOptions(g)"
                  :aria-label="t('groups.colTarget')"
                  @update:value="(v: string) => setGroupTarget(g, v)"
                />
                <PresetServer v-if="g.preset" :group="g" />
                <p v-if="isUdpPortGroup(g)" class="udp-summary">{{ portsSummary(g) }}</p>
                <template v-else-if="isCountry(g)"
                  ><NSelect
                    :value="g.except ? 'except' : 'only'"
                    :options="modeOptions"
                    @update:value="
                      (v) => (g.except = v === 'except' || undefined)
                    " /><NSelect
                    :value="g.countries"
                    multiple
                    filterable
                    :options="countryOptions"
                    @update:value="(v: string[]) => setCountries(g, v)" /><NSelect
                    :value="g.categories ?? []"
                    multiple
                    filterable
                    tag
                    :options="categoryChoices"
                    :placeholder="t('groups.pickCategories')"
                    @update:value="(v: string[]) => setCategories(g, v)"
                /><SelectorEntries :group="g" /></template>
                <DomainEntries
                  v-else
                  :group="g"
                  :status="
                    isPreview(g) ? (previews.get(g) ?? null) : domainStatus
                  "
                  :query="search"
                  :preview="isPreview(g)"
                  :refreshing="refreshing.has(g)"
                  @refresh="(names) => refresh(g, names)"
                />
                <NButton size="small" :disabled="store.groupRenameLocked.value" @click="editGroup(g)">{{
                  t('common.edit')
                }}</NButton>
                <NButton size="small" type="error" @click="removeGroup(g)">{{
                  t('common.delete')
                }}</NButton>
              </div>
            </article>
          </div>
          <p v-if="section.id === 'geo' && section.items.length" class="section-note muted">{{ t('groups.skipped') }}</p>
        </section>
      </div>
      <aside v-if="selectedGroups.length" class="bulk-panel">
        <h2>{{ t('ui.changeRoute') }}</h2>
        <p>{{ t('ui.selected', { n: selectedGroups.length }) }}</p>
        <NSelect
          v-model:value="newTarget"
          :options="bulkTargets"
          :placeholder="t('groups.colTarget')"
          :aria-label="t('groups.colTarget')"
        />
        <div class="bulk-preview">
          <div v-for="g in selectedGroups" :key="groupKey(g)" class="data-row">
            <div>
              <b>{{ g.name }}</b
              ><small
                >{{ targetLabel(g.target) }} →
                {{ newTarget ? targetLabel(newTarget) : '—' }}</small
              >
            </div>
          </div>
        </div>
        <p class="muted">{{ t('ui.unchanged') }}</p>
        <NButton
          type="primary"
          block
          :disabled="!canSaveBulk"
          @click="saveBulk"
          >{{ t('ui.saveDraft') }}</NButton
        >
        <NButton block quaternary @click="selected = new Set()">{{
          t('ui.clear')
        }}</NButton>
      </aside>
    </div>
  </div>
</template>

<style scoped>
:global(.n-modal.group-editor) { width: min(520px, calc(100vw - 24px)); }
.group-editor-form { display: grid; gap: 16px; }
.group-editor-form label { display: block; margin-bottom: 4px; }
.group-editor-form p { margin: 4px 0 0; }
.group-editor-actions { display: flex; justify-content: flex-end; flex-wrap: wrap; gap: 8px; }
.geo-site-address { overflow-wrap: anywhere; }
.udp-summary { overflow-wrap: anywhere; }
.count {
  margin-left: 6px;
  font-size: 11px;
  color: var(--muted);
}
.head-actions {
  display: flex;
  flex-wrap: wrap;
  max-width: 100%;
  gap: 8px;
  flex-shrink: 0;
}
.page-head > div:first-child {
  flex: 1;
  min-width: 0;
}
:deep(.cchip) {
  display: inline-flex;
  align-items: center;
  margin: 2px 4px 2px 0;
  white-space: nowrap;
  font-size: 11px;
  border: 1px solid #3b82f6;
  color: #60a5fa;
  border-radius: 999px;
  padding: 1px 8px;
}
:deep(.cchip-x) {
  margin-left: 4px;
  border: 0;
  background: none;
  color: inherit;
  cursor: pointer;
  padding: 0 2px;
  font-size: 13px;
  line-height: 1;
}
.rules-section + .rules-section {
  margin-top: 28px;
  padding-top: 20px;
  border-top: 1px solid var(--line);
}
.cat-warn {
  margin-bottom: 10px;
}
.cat-warn a {
  color: var(--accent);
}
.rules-section .section-head {
  margin-bottom: 10px;
}
.rules-section h2 {
  font-size: 16px;
  margin: 0;
}
.section-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.section-note,
.section-empty {
  margin: 10px 0;
  font-size: 13px;
}
.section-empty {
  padding: 14px;
  border: 1px solid var(--line);
  border-radius: 6px;
}
:deep(.cchip.except) {
  border-color: var(--accent);
  color: var(--accent);
}
:deep(.gname) {
  display: flex;
  align-items: center;
  gap: 10px;
}
:deep(.gname-text) {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
}
:deep(.tdot) {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex: none;
}
:deep(.tdot.tunnel) {
  background: #3b82f6;
}
:deep(.tdot.direct) {
  background: var(--ok);
}
:deep(.tdot.block) {
  background: var(--bad);
}
:deep(.entries) {
  padding: 4px 8px 8px 40px;
}
:deep(.hint) {
  font-size: 12px;
  color: var(--muted);
  margin-top: 6px;
}
</style>

<style scoped>
.bulk-layout.has-selection {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 320px;
  gap: 28px;
}
.group-tables {
  min-width: 0;
}
.selection-toolbar {
  display: flex;
  gap: 16px;
  align-items: center;
  flex-wrap: wrap;
  padding: 12px 0 20px;
}
.selection-summary {
  display: inline-flex;
  align-items: center;
  gap: 12px;
}
.bulk-panel {
  border-left: 1px solid var(--line);
  padding-left: 28px;
}
.bulk-panel h2 {
  font-size: 22px;
  margin: 10px 0;
}
.bulk-preview {
  max-height: 400px;
  overflow: auto;
}
.bulk-preview small {
  display: block;
  color: var(--muted);
  margin-top: 3px;
}
.mobile-groups {
  display: none;
}
@media (max-width: 1100px) {
  .bulk-layout.has-selection {
    grid-template-columns: minmax(0, 1fr) 280px;
    gap: 18px;
  }
  .bulk-panel {
    padding-left: 18px;
  }
}
@media (max-width: 800px) {
  .page-head {
    flex-direction: column;
  }
  .bulk-layout.has-selection {
    display: block;
  }
  .desktop-groups {
    display: none;
  }
  .mobile-groups {
    display: block;
  }
  .section-actions :deep(.n-button) {
    min-height: 44px;
  }
  .mobile-group {
    border-bottom: 1px solid var(--line);
  }
  .mobile-group-head {
    display: flex;
    gap: 12px;
    align-items: center;
    padding: 16px 0;
  }
  .mobile-group-head :deep(.n-button) {
    white-space: normal;
    height: auto;
    text-align: left;
    flex: 1;
    justify-content: flex-start;
  }
  .mobile-group-head small {
    max-width: 100px;
    overflow-wrap: anywhere;
  }
  .mobile-scope-link {
    display: block;
    width: fit-content;
    margin-bottom: 12px;
  }
  .mobile-group-body {
    display: grid;
    gap: 12px;
    padding: 0 0 18px;
  }
  .bulk-panel {
    position: sticky;
    bottom: 0;
    background: var(--page);
    padding: 14px 0 0;
    border-left: 0;
    border-top: 1px solid var(--line);
    z-index: 5;
  }
  .bulk-panel h2,
  .bulk-preview,
  .bulk-panel > p {
    display: none;
  }
  .bulk-panel :deep(.n-select) {
    margin-bottom: 12px;
  }
  .bulk-panel :deep(.n-button) {
    min-height: 44px;
  }
  .bulk-panel:before {
    content: '';
    position: absolute;
    inset: 0 -18px;
    z-index: -1;
    background: var(--page);
    border-top: 1px solid var(--line);
  }
}
</style>
<style scoped>
.mobile-target-filter {
  display: none;
}
.demo-note {
  font-size: 12px;
  margin: 0 0 12px;
}
@media (max-width: 800px) {
  .page-head p {
    display: none;
  }
  .target-tabs {
    display: none;
  }
  .mobile-target-filter {
    display: block;
    margin-bottom: 12px;
  }
  .selection-toolbar {
    padding: 8px 0 14px;
    gap: 8px;
  }
  .bulk-panel {
    padding-bottom: env(safe-area-inset-bottom);
  }
  .mobile-groups {
    padding-bottom: 12px;
  }
}
</style>
