<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { NAlert, NButton, NCard, NForm, NFormItem, NInput, NInputNumber, NPopconfirm, NSelect, type SelectOption } from 'naive-ui'
import { Shield } from '@lucide/vue'
import { openWrtScopeIssueDetails, parseScopePort, scopeGroupChoice, scopeGroupEligible, scopeIngressOptions, type OpenWrtScopeField } from '../domain/openwrtScope'
import { store } from '../composables/store'
import type { Config, RouterInterface } from '../types'
import type { OpenWrtScopeCapability } from '../composables/useOpenWrtScopeDiscovery'

const props = defineProps<{
  config: Config
  interfaces?: RouterInterface[]
  capability: OpenWrtScopeCapability
  runtime: 'active' | 'guarded' | 'unavailable' | undefined
  appliedScope?: Config['openwrt_scope']
}>()

const { t } = useI18n()

const scope = computed(() => props.config.openwrt_scope)
// Form fields render only when the draft contains a scope.
const draft = computed(() => props.config.openwrt_scope!)
const applied = computed(() => props.appliedScope)
const hasApplied = computed(() => applied.value !== undefined)
const changed = computed(() => {
  const next = scope.value
  const saved = applied.value
  if (!next || !saved) return next !== saved
  return next.ingress !== saved.ingress || next.group !== saved.group || next.dns_listen !== saved.dns_listen ||
    next.dns_upstream !== saved.dns_upstream || next.tcp_port !== saved.tcp_port || next.reply_mark !== saved.reply_mark
})
const canUndoRemoval = store.canUndoOpenWrtScopeRemoval
const removalLocked = computed(() => store.state.applying || store.state.tokenRequired)
const visible = computed(() => scope.value !== undefined || props.capability === 'available' || hasApplied.value || canUndoRemoval.value)
const showConfigure = computed(() => props.capability === 'available' && !scope.value && !hasApplied.value)

const modeNotTProxy = computed(() => props.config.intercept.mode !== 'tproxy')
const hasNDMS = computed(() => Boolean(props.config.ndms_policy) || (props.config.ndms_profiles?.length ?? 0) > 0 || Boolean(props.config.dns?.ndms_records))
const issueDetails = computed(() => openWrtScopeIssueDetails(props.config))
const formIssues = computed(() => issueDetails.value.filter((entry) => entry.field !== 'tproxy' && entry.field !== 'ndms'))
const runtimeType = computed(() => props.runtime === 'active' ? 'success' : props.runtime === 'guarded' ? 'warning' : 'error')
const runtimeText = computed(() => props.runtime ? t(`openwrtScope.runtime.${props.runtime}`) : t('openwrtScope.runtimeUnknown'))
const selectedTarget = computed(() => {
  const group = (props.config.groups ?? []).find((item) => item.name === scope.value?.group)
  if (!group || !scopeGroupEligible(props.config, group)) return null
  const connection = (props.config.connections ?? []).find((item) => item.id === group.target)
  const device = connection?.outbound?.bind_interface
  if (!connection || typeof device !== 'string' || !device) return null
  return { target: connection.name || connection.id, device }
})

function fieldIssue(field: OpenWrtScopeField) {
  return issueDetails.value.find((entry) => entry.field === field)
}

function issueText(entry: { key: string; params?: Record<string, string | number> }) {
  return t(entry.key, entry.params ?? {})
}

function feedback(field: OpenWrtScopeField, hint: string) {
  const entry = fieldIssue(field)
  return entry ? issueText(entry) : t(hint)
}

function validationStatus(field: OpenWrtScopeField) {
  return fieldIssue(field) ? 'error' as const : undefined
}

const ingressOptions = computed<SelectOption[]>(() =>
  scopeIngressOptions(props.config, props.interfaces).map(({ value, label, state }) => ({
    value,
    disabled: state === 'blocked',
    label: state ? `${label} · ${t(state === 'down' ? 'openwrtScope.ingressDown' :
      state === 'blocked' ? 'openwrtScope.ingressBlocked' : 'openwrtScope.ingressMissing')}` : label,
  })),
)

const groupCandidates = computed(() => (props.config.groups ?? []).flatMap((group) => {
  const state = scopeGroupChoice(props.config, group)
  return state ? [{ name: group.name, state }] : []
}))
const groupOptions = computed<SelectOption[]>(() => {
  const options = groupCandidates.value.map(({ name, state }) => ({
    value: name, label: state === 'eligible' ? name : `${name} · ${t('openwrtScope.groupNeedsRules')}`,
  }))
  const selected = scope.value?.group
  if (selected && !options.some((option) => option.value === selected)) {
    options.unshift({ value: selected, label: `${selected} · ${t('openwrtScope.groupInvalid')}` })
  }
  return options
})

function listenParts(value: string) {
  const colon = value.indexOf(':')
  if (colon < 0 || value.indexOf(':', colon + 1) >= 0) return { address: value, port: null as number | null }
  const port = parseScopePort(value.slice(colon + 1))
  return { address: value.slice(0, colon), port }
}

function joinListen(address: string, port: number | null) {
  const host = address.trim()
  if (!host && !port) return ''
  if (!host) return `:${port}`
  return port ? `${host}:${port}` : host
}

const dnsAddress = computed({
  get: () => listenParts(draft.value?.dns_listen ?? '').address,
  set: (value: string) => {
    if (!draft.value) return
    const current = listenParts(draft.value.dns_listen)
    const next = listenParts(value)
    draft.value.dns_listen = joinListen(next.address, next.port ?? current.port)
  },
})

const dnsPort = computed({
  get: () => listenParts(draft.value?.dns_listen ?? '').port,
  set: (value: number | null) => {
    if (!draft.value) return
    const address = listenParts(draft.value.dns_listen).address
    draft.value.dns_listen = joinListen(address, value && value > 0 ? value : null)
  },
})

const dnsUpstream = computed({
  get: () => (draft.value?.dns_upstream ?? '').replace(/^udp:\/\//, ''),
  set: (value: string) => {
    if (!draft.value) return
    const resolver = value.trim().replace(/^udp:\/\//, '')
    draft.value.dns_upstream = resolver ? `udp://${resolver}` : ''
  },
})

const tcpPort = computed({
  get: () => draft.value?.tcp_port || null,
  set: (value: number | null) => {
    if (draft.value) draft.value.tcp_port = value ?? 0
  },
})

const replyMark = computed({
  get: () => draft.value?.reply_mark || null,
  set: (value: number | null) => {
    if (draft.value) draft.value.reply_mark = value ?? 0
  },
})
</script>

<template>
  <NCard v-if="visible" id="openwrt-scope-settings" size="small" class="openwrt-scope">
    <template #header>
      <span class="hdr"><Shield :size="16" /> {{ t('openwrtScope.title') }}</span>
    </template>

    <p class="hint">{{ t('openwrtScope.intro') }}</p>

    <div class="alert-stack">
      <NAlert v-if="scope && capability === 'unsupported'" type="warning" :show-icon="false" role="status">
        {{ t('openwrtScope.unavailable') }}
      </NAlert>
      <NAlert
        v-if="applied"
        :type="runtime ? runtimeType : 'info'"
        :title="t('openwrtScope.appliedGroup', { group: applied.group, ingress: applied.ingress })"
        role="status"
      >{{ runtimeText }}</NAlert>
      <NAlert v-if="!scope && applied" type="info" :show-icon="false" role="status">
        {{ t('openwrtScope.runtime.pendingRemoval', { group: applied.group }) }}
      </NAlert>
      <NAlert v-if="scope && modeNotTProxy" type="warning" :title="t('openwrtScope.tproxyRequired')">
        <router-link :to="{ name: 'settings', query: { section: 'network' }, hash: '#interception-settings' }">
          {{ t('openwrtScope.openInterception') }}
        </router-link>
      </NAlert>
      <NAlert v-if="scope && hasNDMS" type="warning" :show-icon="false">
        {{ t('openwrtScope.issues.ndmsUnsupported') }}
      </NAlert>
      <NAlert v-if="changed && scope?.group && scope.ingress" type="warning" :show-icon="false">
        {{ t('openwrtScope.groupReserved', { group: scope.group, ingress: scope.ingress }) }}
      </NAlert>
      <NAlert v-if="changed && scope" type="info" :show-icon="false">{{ t('openwrtScope.draftNotice') }}</NAlert>
    </div>

    <NAlert v-if="showConfigure" type="warning" :show-icon="false">{{ t('openwrtScope.optInWarning') }}</NAlert>
    <div v-if="canUndoRemoval || showConfigure" class="actions">
      <NButton v-if="canUndoRemoval" :disabled="removalLocked" @click="store.undoOpenWrtScopeRemoval()">{{ t('openwrtScope.undoRemoval') }}</NButton>
      <NButton v-if="showConfigure" type="primary" :disabled="removalLocked" @click="store.configureOpenWrtScope()">
        {{ t(canUndoRemoval ? 'openwrtScope.startOver' : 'openwrtScope.configure') }}
      </NButton>
    </div>

    <template v-if="scope">
      <NAlert
        v-if="formIssues.length"
        type="error"
        :title="t('openwrtScope.issues.title')"
        role="alert"
        class="issue-summary"
      >
        <ul class="issues">
          <li v-for="(entry, index) in formIssues" :key="`${entry.field}:${entry.key}:${index}`">
            {{ issueText(entry) }}
          </li>
        </ul>
      </NAlert>

      <NForm label-placement="top" class="scope-form">
        <div class="scope-grid">
          <NFormItem
            :label="t('openwrtScope.ingress')"
            :feedback="feedback('ingress', 'openwrtScope.ingressHint')"
            :validation-status="validationStatus('ingress')"
          >
            <NSelect
              :value="draft.ingress || null"
              @update:value="value => draft.ingress = value ?? ''"
              :options="ingressOptions"
              :input-props="{ 'aria-label': t('openwrtScope.ingress') }"
              filterable
              :placeholder="t('openwrtScope.ingressPlaceholder')"
            />
          </NFormItem>

          <NFormItem
            :label="t('openwrtScope.group')"
            :feedback="feedback('group', 'openwrtScope.groupHint')"
            :validation-status="validationStatus('group')"
          >
            <NSelect
              :value="draft.group || null"
              @update:value="value => draft.group = value ?? ''"
              :options="groupOptions"
              :input-props="{ 'aria-label': t('openwrtScope.group') }"
              filterable
              :placeholder="t('openwrtScope.groupPlaceholder')"
            />
          </NFormItem>

          <NFormItem
            :label="t('openwrtScope.dnsAddress')"
            :feedback="feedback('dnsListen', 'openwrtScope.dnsAddressHint')"
            :validation-status="validationStatus('dnsListen')"
          >
            <NInput
              v-model:value="dnsAddress"
              class="mono"
              placeholder="192.168.1.5"
              :input-props="{ 'aria-label': t('openwrtScope.dnsAddress'), inputmode: 'decimal', autocomplete: 'off', spellcheck: false }"
            />
          </NFormItem>

          <NFormItem
            :label="t('openwrtScope.dnsUpstream')"
            :feedback="feedback('dnsUpstream', 'openwrtScope.dnsUpstreamHint')"
            :validation-status="validationStatus('dnsUpstream')"
          >
            <NInput
              v-model:value="dnsUpstream"
              class="mono"
              placeholder="10.77.0.53"
              :input-props="{ 'aria-label': t('openwrtScope.dnsUpstream'), inputmode: 'text', autocomplete: 'off', spellcheck: false }"
            />
          </NFormItem>
        </div>

        <p v-if="!groupCandidates.length || fieldIssue('group')" class="hint group-help">
          <template v-if="!groupCandidates.length">{{ t('openwrtScope.noGroup') }} </template>
          <template v-if="!scope.group">{{ t('openwrtScope.groupHint') }} </template>
          <router-link :to="{ name: 'groups' }">{{ t('openwrtScope.openGroups') }}</router-link>
        </p>

        <p v-if="selectedTarget" class="target-preview">
          {{ t('openwrtScope.selectedTarget', selectedTarget) }}
        </p>

        <details class="advanced">
          <summary>{{ t('openwrtScope.advanced') }}</summary>
          <p class="hint">{{ t('openwrtScope.advancedHint') }}</p>
          <div class="scope-grid">
            <NFormItem
              :label="t('openwrtScope.dnsPort')"
              :feedback="fieldIssue('dnsListen') ? issueText(fieldIssue('dnsListen')!) : undefined"
              :validation-status="validationStatus('dnsListen')"
            >
              <NInputNumber
                v-model:value="dnsPort"
                :min="1"
                :max="65535"
                :precision="0"
                :step="1"
                :show-button="false"
                clearable
                placeholder="15354"
                :input-props="{ 'aria-label': t('openwrtScope.dnsPort'), inputmode: 'numeric' }"
              />
            </NFormItem>

            <NFormItem
              :label="t('openwrtScope.tcpPort')"
              :feedback="fieldIssue('tcpPort') ? issueText(fieldIssue('tcpPort')!) : undefined"
              :validation-status="validationStatus('tcpPort')"
            >
              <NInputNumber
                v-model:value="tcpPort"
                :min="1"
                :max="65535"
                :precision="0"
                :step="1"
                :show-button="false"
                clearable
                placeholder="18082"
                :input-props="{ 'aria-label': t('openwrtScope.tcpPort'), inputmode: 'numeric' }"
              />
            </NFormItem>

            <NFormItem
              :label="t('openwrtScope.replyMark')"
              :feedback="fieldIssue('replyMark') ? issueText(fieldIssue('replyMark')!) : t('openwrtScope.replyMarkHint')"
              :validation-status="validationStatus('replyMark')"
            >
              <NInputNumber
                v-model:value="replyMark"
                :min="1"
                :max="4294967295"
                :precision="0"
                :step="1"
                :show-button="false"
                clearable
                placeholder="12"
                :input-props="{ 'aria-label': t('openwrtScope.replyMark'), inputmode: 'numeric' }"
              />
            </NFormItem>
          </div>
        </details>
      </NForm>
      <p class="hint">{{ t('openwrtScope.tcpMatchHint') }}</p>

      <div class="actions">
        <NPopconfirm
          :positive-text="t('openwrtScope.removeConfirm')"
          :negative-text="t('common.cancel')"
          @positive-click="store.removeOpenWrtScope()"
        >
          <template #trigger>
            <NButton type="error" secondary size="small" :disabled="removalLocked">{{ t('openwrtScope.remove') }}</NButton>
          </template>
          {{ applied
            ? t('openwrtScope.removeConfirmText', { group: applied.group })
            : t('openwrtScope.removeDraft') }}
        </NPopconfirm>
      </div>
    </template>
  </NCard>
</template>

<style scoped>
.openwrt-scope :deep(.n-card-header) {
  padding-bottom: 8px;
}
.hdr {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
.hint {
  margin: 0 0 12px;
  color: var(--muted);
  font-size: 12px;
  font-weight: normal;
}
.group-help a {
  color: var(--accent);
}
.alert-stack {
  display: grid;
  gap: 10px;
  margin-bottom: 14px;
}
.alert-stack :deep(.n-alert) {
  margin: 0;
}
.alert-stack a {
  color: var(--accent);
}
.scope-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px 22px;
  align-items: start;
}
.scope-form {
  margin-top: 4px;
}
.target-preview {
  margin: 0 0 14px;
  padding: 8px 10px;
  border: 1px solid var(--line);
  border-radius: 6px;
  color: var(--muted);
  font-size: 13px;
}
.advanced {
  margin-top: 4px;
  padding-top: 14px;
  border-top: 1px solid var(--line);
}
.advanced summary {
  cursor: pointer;
  font-weight: 600;
}
.advanced .hint {
  margin-top: 10px;
}
.issue-summary {
  margin-bottom: 14px;
}
.issues {
  margin: 8px 0 0;
  padding-left: 18px;
}
.actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-top: 14px;
}
@media (max-width: 640px) {
  .scope-grid {
    grid-template-columns: 1fr;
    gap: 0;
  }
}
</style>
