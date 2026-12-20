<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { RouterLink } from 'vue-router'
import {
  NAlert,
  NButton,
  NCheckbox,
  NInput,
  NSelect,
  NTab,
  NTabs,
  useDialog,
  useMessage,
} from 'naive-ui'
import { ListChecks, Search } from '@lucide/vue'
import { api } from '../api'
import GroupPriority from '../components/GroupPriority.vue'
import NativeRuleSetsPanel from '../components/NativeRuleSetsPanel.vue'
import ResourceExchangePanel from '../components/ResourceExchangePanel.vue'
import DomainGroupModal from '../components/groups/DomainGroupModal.vue'
import GeoSiteSourceModal from '../components/groups/GeoSiteSourceModal.vue'
import GroupBulkPanel from '../components/groups/GroupBulkPanel.vue'
import GroupRulesSection, { type GroupRow, type GroupSectionId } from '../components/groups/GroupRulesSection.vue'
import UdpGroupModal from '../components/groups/UdpGroupModal.vue'
import type { GeoSiteCatalog } from '../components/groups/useGeoSiteAction'
import { selectableTargets, store, targets } from '../composables/store'
import { groupDisabledEntryKeys, ruleActive } from '../composables/useActivation'
import {
  canonicalEntry,
  entryIdentity,
  geoIdentity,
  isGeo,
  ruleTotal,
} from '../domain/activation'
import { inspectFakeIPGroup } from '../domain/fakeIP'
import { categoryOptions, hasCategoryDatabase } from '../domain/geoip'
import { changeGroupTargets, groupDNSMode, groupKey, isUdpPortGroup } from '../domain/groups'
import { pruneUnusedGeoSite } from '../domain/nativeRuleSets'
import type { DomainStatus, GeoBuiltin, Group } from '../types'

const scopeSettings = { name: 'settings', query: { section: 'network' }, hash: '#openwrt-scope-settings' }

const domainStatus = ref<DomainStatus | null>(null)
const nativeRuleSetsPanel = ref<InstanceType<typeof NativeRuleSetsPanel>>()
const geoSiteSourceModal = ref<InstanceType<typeof GeoSiteSourceModal>>()
const domainGroupModal = ref<InstanceType<typeof DomainGroupModal>>()
const udpGroupModal = ref<InstanceType<typeof UdpGroupModal>>()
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
  const wanted = names ?? g.entries.flatMap((entry) => {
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
  return name && !groups.value.some((group) => group.name === name) ? name : undefined
})
const tproxy = computed(() => store.state.config?.intercept.mode === 'tproxy')

// Filter groups by all targets, one connection, direct routing, or blocking.
const tabs = computed(() => [
  { label: t('groups.all'), value: 'all' },
  ...targets.value,
])

const categoryChoices = computed(() => categoryOptions(builtins.value, groups.value))
const noCategoryDB = computed(
  () =>
    groups.value.some(
      (g) =>
        !g.disabled &&
        (g.categories ?? []).some(
          (label) => !(g.disabled_categories ?? []).some((flag) => geoIdentity(flag) === geoIdentity(label)),
        ),
    ) && !hasCategoryDatabase(store.state.config!.geoip.databases, builtins.value),
)

const filtered = computed<GroupRow[]>(() => {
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
const rows = computed(() => filtered.value.filter(({ g }) => !isGeo(g) && !isUdpPortGroup(g)))
const udpRows = computed(() => filtered.value.filter(({ g }) => isUdpPortGroup(g)))
const countryRows = computed(() => filtered.value.filter(({ g }) => isGeo(g) && !isUdpPortGroup(g)))

const sections = computed<{ id: GroupSectionId; label: string; items: GroupRow[] }[]>(() => [
  { id: 'domain', label: t('ui.domainGroups'), items: rows.value },
  { id: 'udp', label: t('groups.udpPorts'), items: udpRows.value },
  { id: 'geo', label: t('groups.byGeo'), items: countryRows.value },
])

const selected = ref(new Set<string>())
const selectedGroups = computed(() =>
  groups.value.filter((g) => selected.value.has(groupKey(g))),
)
const hiddenSelected = computed(
  () =>
    selectedGroups.value.filter((g) => !filtered.value.some((r) => r.g === g)).length,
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
function saveBulk(target: string, allowedTargets: string[]) {
  if (!selectedGroups.value.length) return
  changeGroupTargets(groups.value, selected.value, target, allowedTargets)
  selected.value = new Set()
}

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

const geoSiteURL = computed(() => store.state.config?.geosite_url ?? '')
const geoSiteAvailable = computed(() => api.nativeRuleSetsAvailable && !domainStatus.value?.demo)
const geoSiteCatalog = shallowRef<GeoSiteCatalog>()
const geoSiteBusy = computed(() => !!geoSiteSourceModal.value?.busy || !!domainGroupModal.value?.busy)
const geoSiteLocked = computed(
  () => !!geoSiteSourceModal.value?.locked || !!domainGroupModal.value?.locked || store.groupRenameLocked.value,
)

watch(geoSiteURL, (url, previousURL) => {
  if (url !== previousURL) geoSiteCatalog.value = undefined
}, { flush: 'sync' })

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

function openGeoSiteSource() {
  if (!geoSiteAvailable.value || geoSiteLocked.value) return
  geoSiteSourceModal.value?.open()
}

function addGroup() {
  if (geoSiteBusy.value) return
  domainGroupModal.value?.open(undefined, allowedTarget(tab.value))
}

function editGroup(group: Group) {
  if (isUdpPortGroup(group)) return udpGroupModal.value?.open(group)
  if (geoSiteBusy.value) return
  domainGroupModal.value?.open(group, allowedTarget(tab.value))
}

function addUdpGroup() {
  udpGroupModal.value?.open()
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
        : isGeo(g) || isUdpPortGroup(g)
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

    <GeoSiteSourceModal
      ref="geoSiteSourceModal"
      v-model:catalog="geoSiteCatalog"
      :available="geoSiteAvailable"
    />

    <DomainGroupModal
      ref="domainGroupModal"
      v-model:catalog="geoSiteCatalog"
      :groups="groups"
      :available="geoSiteAvailable"
      @created="appendGroup"
      @expand="expanded = [$event]"
    />

    <UdpGroupModal
      ref="udpGroupModal"
      :groups="groups"
      :tproxy="tproxy"
      :active-tab="tab"
      @created="appendGroup"
    />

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
        <GroupRulesSection
          v-for="section in sections"
          :key="section.id"
          v-model:expanded="expanded"
          :id="section.id"
          :label="section.label"
          :items="section.items"
          :selected="selected"
          :search="search"
          :filtered-by-control="!!search.trim() || tab !== 'all'"
          :tproxy="tproxy"
          :no-category-db="noCategoryDB"
          :category-choices="categoryChoices"
          :fake-ip-badges="fakeIPBadges"
          :domain-status="domainStatus"
          :previews="previews"
          :refreshing="refreshing"
          :is-preview="isPreview"
          :shows-group-dns="showsGroupDNS"
          @select="selectGroup"
          @edit="editGroup"
          @remove="removeGroup"
          @refresh="refresh"
          @add-domain="addGroup"
          @add-udp="addUdpGroup"
          @add-country="addCountryGroup"
          @add-category="addCategoryGroup"
        />
      </div>
      <GroupBulkPanel
        v-if="selectedGroups.length"
        :selected-groups="selectedGroups"
        @apply="saveBulk"
        @clear="selected = new Set()"
      />
    </div>
  </div>
</template>

<style scoped>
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
.mobile-target-filter {
  display: none;
}
.demo-note {
  font-size: 12px;
  margin: 0 0 12px;
}
@media (max-width: 1100px) {
  .bulk-layout.has-selection {
    grid-template-columns: minmax(0, 1fr) 280px;
    gap: 18px;
  }
}
@media (max-width: 800px) {
  .page-head {
    flex-direction: column;
  }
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
  .bulk-layout.has-selection {
    display: block;
  }
  .selection-toolbar {
    padding: 8px 0 14px;
    gap: 8px;
  }
}
</style>
