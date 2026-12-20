<script setup lang="ts">
import { computed, h } from 'vue'
import { useI18n } from 'vue-i18n'
import { RouterLink } from 'vue-router'
import {
  NAlert,
  NButton,
  NCheckbox,
  NDataTable,
  NSelect,
  NSwitch,
  type DataTableColumns,
} from 'naive-ui'
import { Globe, Plus, RefreshCw, Tags, Trash2 } from '@lucide/vue'
import DomainEntries from '../DomainEntries.vue'
import PresetServer from '../PresetServer.vue'
import SelectorEntries from '../SelectorEntries.vue'
import { selectableTargets, store, targetLabel } from '../../composables/store'
import { ruleActive } from '../../composables/useActivation'
import { countries } from '../../composables/useCountries'
import {
  dropRemoved,
  geoIdentity,
  geoInactive,
  isGeo,
  ruleTotal,
  setGroupEnabled,
  showGroupRuleCount,
} from '../../domain/activation'
import { groupAllowsTarget, groupKey, isUdpPortGroup, setGroupTarget } from '../../domain/groups'
import { flag } from '../../utils/countries'
import type { DomainStatus, Group } from '../../types'

export type GroupRow = { g: Group; key: string }
export type GroupSectionId = 'domain' | 'udp' | 'geo'

const scopeSettings = { name: 'settings', query: { section: 'network' }, hash: '#openwrt-scope-settings' }
const interceptionSettings = { name: 'settings', query: { section: 'network' }, hash: '#interception-settings' }

const props = defineProps<{
  id: GroupSectionId
  label: string
  items: GroupRow[]
  selected: ReadonlySet<string>
  search: string
  filteredByControl: boolean
  tproxy: boolean
  noCategoryDb?: boolean
  categoryChoices: { label: string; value: string }[]
  fakeIpBadges: ReadonlyMap<Group, string>
  domainStatus: DomainStatus | null
  previews: ReadonlyMap<Group, DomainStatus>
  refreshing: ReadonlySet<Group>
  isPreview: (g: Group) => boolean
  showsGroupDns: (g: Group) => boolean
}>()

const expanded = defineModel<string[]>('expanded', { required: true })

const emit = defineEmits<{
  select: [group: Group, checked: boolean]
  edit: [group: Group]
  remove: [group: Group]
  refresh: [group: Group, names?: string[]]
  'add-domain': []
  'add-udp': []
  'add-country': []
  'add-category': []
}>()

const { t } = useI18n()

function scopeBadge(group: Group) {
  const state = store.scopeGroupState(group.name)
  return state && t(`openwrtScope.groupBadge.${state}`)
}

function groupSwitchLocked(group: Group) {
  return !!group.disabled && isUdpPortGroup(group) && !props.tproxy
}

function portsSummary(group: Group) {
  const ports = group.udp_ports!
  const shown = ports.slice(0, 3).join(', ')
  return ports.length > 3 ? t('groups.udpMore', { shown, n: ports.length - 3 }) : shown
}

const groupTargetOptions = (g: Group) =>
  selectableTargets(g.target, !g.native_rule_sets?.length)
    .filter(({ value, disabled }) => disabled || groupAllowsTarget(g, value))

const countryOptions = computed(() =>
  countries.value.map((c) => ({
    label: `${flag(c.code)} ${c.name}`,
    value: c.code,
  })),
)

const modeOptions = computed(() => [
  { label: t('groups.onlyThese'), value: 'only' },
  { label: t('groups.allExcept'), value: 'except' },
])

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

const selectionColumn = () => ({
  title: '',
  key: 'selected',
  width: 44,
  render: ({ g }: GroupRow) =>
    h(NCheckbox, {
      checked: props.selected.has(groupKey(g)),
      'aria-label': g.name,
      'onUpdate:checked': (v: boolean) => emit('select', g, v),
    }),
})

const switchColumn = () => ({
  title: t('groups.colOn'),
  key: 'enabled',
  width: 72,
  render: ({ g }: GroupRow) => h(NSwitch, {
    size: 'small',
    value: !g.disabled,
    disabled: groupSwitchLocked(g),
    'aria-label': t('groups.toggleGroup', { name: g.name }),
    'onUpdate:value': (enabled: boolean) => setGroupEnabled(g, enabled),
    onClick: (event: Event) => event.stopPropagation(),
  }),
})

const nameCell = (g: Group) =>
  h('div', { class: 'gname' }, [
    h('i', {
      class: ['tdot', g.target === 'block' ? 'block' : g.target === 'direct' ? 'direct' : 'tunnel'],
      title: targetLabel(g.target),
    }),
    h('div', { class: 'gname-text' }, [
      h(NButton, {
        text: true,
        strong: true,
        disabled: store.groupRenameLocked.value,
        onClick: () => emit('edit', g),
      }, { default: () => g.name }),
      props.fakeIpBadges.has(g) ? h('span', { class: 'pill dim' }, props.fakeIpBadges.get(g)) : null,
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

const removeCell = (g: Group) =>
  h(
    NButton,
    {
      size: 'small',
      quaternary: true,
      type: 'error',
      title: t('groups.deleteGroup'),
      'aria-label': t('groups.deleteGroup'),
      onClick: () => emit('remove', g),
    },
    { icon: () => h(Trash2, { size: 15 }) },
  )

const countryColumns = computed<DataTableColumns<GroupRow>>(() => [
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
        options: props.categoryChoices,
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
])

const explicitColumns = (udp: boolean): DataTableColumns<GroupRow> => [
  selectionColumn(),
  switchColumn(),
  ...(udp ? [] : [{
    type: 'expand' as const,
    renderExpand: ({ g }: GroupRow) =>
      h(DomainEntries, {
        group: g,
        status: props.isPreview(g) ? (props.previews.get(g) ?? null) : props.domainStatus,
        query: props.search,
        preview: props.isPreview(g),
        refreshing: props.refreshing.has(g),
        onRefresh: (names: string[]) => emit('refresh', g, names),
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
        !udp && props.showsGroupDns(g) && h(
          NButton,
          {
            size: 'small',
            quaternary: true,
            loading: props.refreshing.has(g),
            title: t('domains.refreshGroup'),
            'aria-label': `${t('domains.refreshGroup')}: ${g.name}`,
            onClick: () => emit('refresh', g),
          },
          { icon: () => h(RefreshCw, { size: 15 }) },
        ),
        removeCell(g),
      ]),
  },
]

const tableColumns = computed<DataTableColumns<GroupRow>>(() => {
  if (props.id === 'geo') return countryColumns.value
  return explicitColumns(props.id === 'udp')
})

function toggleExpanded(key: string) {
  expanded.value = expanded.value.includes(key)
    ? expanded.value.filter((k) => k !== key)
    : [...expanded.value, key]
}
</script>

<template>
  <section class="rules-section" :aria-labelledby="`rules-${id}-heading`">
    <div class="section-head">
      <h2 :id="`rules-${id}-heading`">{{ label }}</h2>
      <div class="section-actions">
        <template v-if="id === 'geo'">
          <NButton @click="emit('add-country')">
            <template #icon><Globe :size="16" /></template>
            {{ t('groups.byCountry') }}
          </NButton>
          <NButton @click="emit('add-category')">
            <template #icon><Tags :size="16" /></template>
            {{ t('groups.byCategory') }}
          </NButton>
        </template>
        <NButton v-else-if="id === 'udp'" type="primary" :disabled="store.groupRenameLocked.value" @click="emit('add-udp')">
          <template #icon><Plus :size="16" /></template>
          {{ t('groups.udpAdd') }}
        </NButton>
        <NButton v-else type="primary" @click="emit('add-domain')">
          <template #icon><Plus :size="16" /></template>
          {{ t('groups.group') }}
        </NButton>
      </div>
    </div>
    <template v-if="id === 'geo'">
      <p class="section-note muted">{{ t('groups.countryIntro') }} {{ t('groups.countrySwitch') }}</p>
      <NAlert v-if="noCategoryDb && items.length" type="warning" class="cat-warn">
        {{ t('groups.noCategoryDB') }}
        <RouterLink to="/lists/geoip">{{ t('nav.geoip') }}</RouterLink>
      </NAlert>
    </template>
    <template v-else-if="id === 'udp'">
      <p class="section-note muted">{{ t('groups.udpIntro') }}</p>
      <p v-if="!tproxy" class="section-note muted">
        {{ t('groups.udpRequiresTProxy') }}
        <RouterLink :to="interceptionSettings">{{ t('settings.intercept') }}</RouterLink>
      </p>
    </template>
    <p v-if="!items.length" class="section-empty muted">
      {{ t(filteredByControl ? 'groups.noMatchingRules' : id === 'geo' ? 'groups.noGeoRules' : id === 'udp' ? 'groups.noUdpGroups' : 'groups.noDomainGroups') }}
    </p>
    <div v-if="items.length" class="desktop-groups">
      <NDataTable
        v-model:expanded-row-keys="expanded"
        :columns="tableColumns"
        :data="items"
        :row-key="(r: GroupRow) => r.key"
        :bordered="false"
        :scroll-x="id === 'geo' ? 1040 : 600"
        size="small"
      />
    </div>
    <div v-if="items.length" class="mobile-groups">
      <article
        v-for="{ g, key } in items"
        :key="key"
        class="mobile-group"
      >
        <div class="mobile-group-head">
          <NSwitch size="small" :value="!g.disabled" :disabled="groupSwitchLocked(g)" :aria-label="t('groups.toggleGroup', { name: g.name })" @update:value="(v: boolean) => setGroupEnabled(g, v)" />
          <NCheckbox
            :checked="selected.has(key)"
            :aria-label="g.name"
            @update:checked="(v) => emit('select', g, v)"
          /><NButton
            text
            @click="toggleExpanded(key)"
            >{{ g.name }}</NButton
          ><small class="muted">
            <template v-if="showGroupRuleCount(g)">{{ t('groups.activeRules', { n: ruleActive(g), total: ruleTotal(g) }) }} · </template>{{ targetLabel(g.target) }}
            <template v-if="g.native_rule_sets?.length"> · {{ t('nativeSRS.groupCount', { n: g.native_rule_sets.length }) }}</template>
            <template v-if="fakeIpBadges.has(g)"> · {{ fakeIpBadges.get(g) }}</template>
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
          <template v-else-if="isGeo(g)"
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
            @refresh="(names) => emit('refresh', g, names)"
          />
          <NButton size="small" :disabled="store.groupRenameLocked.value" @click="emit('edit', g)">{{
            t('common.edit')
          }}</NButton>
          <NButton size="small" type="error" @click="emit('remove', g)">{{
            t('common.delete')
          }}</NButton>
        </div>
      </article>
    </div>
    <p v-if="id === 'geo' && items.length" class="section-note muted">{{ t('groups.skipped') }}</p>
  </section>
</template>

<style scoped>
.udp-summary { overflow-wrap: anywhere; }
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
.mobile-groups {
  display: none;
}
@media (max-width: 800px) {
  .desktop-groups {
    display: none;
  }
  .mobile-groups {
    display: block;
    padding-bottom: 12px;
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
}
</style>
