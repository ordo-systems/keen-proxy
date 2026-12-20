<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  NAlert, NButton, NCard, NCheckbox, NForm, NFormItem, NInput, NInputNumber, NModal,
  NRadioButton, NRadioGroup, NSwitch, NTag, useDialog, useMessage,
} from 'naive-ui'
import { api } from '../api'
import { ApiError } from '../apiError'
import { store } from '../composables/store'
import { protocolOf, serverOf } from '../utils/conn'
import { bytes, ago } from '../composables/useFormat'
import { routerTimestamp } from '../composables/useRouterTimestamp'
import { healthState } from '../composables/health'
import { addBackup, moveBackup, removeBackup, selectMember, setMode as updateMode } from '../domain/subscriptionOrder'
import { parseSubscriptionUserAgent, subscriptionUserAgentMaxBytes, subscriptionUserAgentPasteText } from '../domain/subscriptionUserAgent'
import type { Connection, Subscription, SubscriptionMode, SubscriptionPreview } from '../types'

const { t } = useI18n()
const message = useMessage()
const dialog = useDialog()
const cfg = computed(() => store.state.config!)
const subs = computed(() => cfg.value.subscriptions!)
const status = computed(() => store.state.status)
const busy = ref<Record<string, boolean>>({})

const showForm = ref(false)
const isNew = ref(false)
let editRevision: string | undefined
const form = ref({ id: '', name: '', url: '', user_agent: '', send_hwid: false, mode: 'auto' as SubscriptionMode, selected: undefined as string | undefined, manual_backups: undefined as string[] | undefined, auto_update: true, minutes: 10 })
const userAgent = computed(() => parseSubscriptionUserAgent(form.value.user_agent))
const userAgentPasteRejected = ref(false)
const userAgentError = computed(() => {
  if (userAgentPasteRejected.value) return t('subs.userAgentPasteRejected')
  if (userAgent.value.error === 'length') return t('subs.userAgentTooLong', { max: subscriptionUserAgentMaxBytes })
  if (userAgent.value.error === 'controls') return t('subs.userAgentInvalid')
  return ''
})
const preview = ref<SubscriptionPreview | null>(null)
const previewBusy = ref(false)
const previewError = ref('')
let previewRevision = 0

// Results belong to the exact request settings and dialog session that started them.
watch(() => [showForm.value, form.value.url, form.value.user_agent, form.value.send_hwid], () => {
  previewRevision++
  previewBusy.value = false
  preview.value = null
  previewError.value = ''
}, { flush: 'sync' })

function newId(): string {
  return 'sub-' + Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, '0')).join('')
}
function validURL(raw: string): boolean {
  try {
    const u = new URL(raw)
    return u.protocol === 'http:' || u.protocol === 'https:'
  } catch {
    return false
  }
}
function openAdd() {
  isNew.value = true
  userAgentPasteRejected.value = false
  form.value = { id: newId(), name: '', url: '', user_agent: '', send_hwid: false, mode: 'auto', selected: undefined, manual_backups: undefined, auto_update: true, minutes: 10 }
  showForm.value = true
}
function openEdit(s: Subscription) {
  isNew.value = false
  userAgentPasteRejected.value = false
  editRevision = cfg.value.revision
  form.value = { id: s.id, name: s.name, url: s.url, user_agent: s.user_agent ?? '', send_hwid: s.send_hwid ?? false, mode: s.mode, selected: s.selected, manual_backups: s.manual_backups, auto_update: s.auto_update, minutes: Math.max(1, Math.round((s.refresh_interval || 600) / 60)) }
  showForm.value = true
}
function setUserAgent(value: string) {
  userAgentPasteRejected.value = false
  form.value.user_agent = value
}
// Only override the default paste when the single-line input would remove or accept forbidden characters.
function pasteUserAgent(event: ClipboardEvent) {
  const input = event.target
  if (!(input instanceof HTMLInputElement) || !event.clipboardData) return
  const text = event.clipboardData.getData('text/plain')
  const line = subscriptionUserAgentPasteText(text)
  userAgentPasteRejected.value = line === null
  if (line === text) return
  event.preventDefault()
  if (!line) return
  const start = input.selectionStart ?? input.value.length
  input.setRangeText(line, start, input.selectionEnd ?? start, 'end')
  setUserAgent(input.value)
}
// The dialog reuses the card's mode transition: switching to manual picks an
// enabled server, switching to auto clears the selection, so Apply is never
// rejected for a mode change alone.
function setFormMode(mode: SubscriptionMode) {
  const s = subs.value.find((x) => x.id === form.value.id)
  updateMode(form.value, mode, s ? members(s) : [])
}
async function runPreview() {
  const override = userAgent.value.value
  if (previewBusy.value || override === null) return
  if (!validURL(form.value.url)) {
    previewError.value = t('subs.urlInvalid')
    return
  }
  previewBusy.value = true
  previewError.value = ''
  preview.value = null
  const revision = previewRevision
  try {
    const result = await api.subscriptionPreview(form.value.url, form.value.send_hwid, override)
    if (revision === previewRevision) preview.value = result
  } catch (e) {
    if (revision === previewRevision) previewError.value = (e as Error).message
  } finally {
    if (revision === previewRevision) previewBusy.value = false
  }
}
function saveForm() {
  const override = userAgent.value.value
  if (override === null) return
  const f = form.value
  if (!isNew.value && (editRevision !== cfg.value.revision || !subs.value.some(s => s.id === f.id))) {
    message.error(t('subs.staleEdit'))
    showForm.value = false
    return
  }
  if (!validURL(f.url)) {
    message.error(t('subs.urlInvalid'))
    return
  }
  if (f.auto_update && f.minutes < 1) {
    message.error(t('subs.minutesInvalid'))
    return
  }
  let name = f.name.trim()
  if (!name) name = new URL(f.url).hostname
  const existing = subs.value.find((s) => s.id === f.id)
  const patch = {
    name, url: f.url.trim(), mode: f.mode,
    user_agent: override || undefined,
    send_hwid: f.send_hwid || undefined,
    selected: f.mode === 'manual' ? f.selected : undefined,
    manual_backups: f.mode === 'manual' && f.selected && existing?.url === f.url.trim() ? f.manual_backups : undefined,
    selection_required: f.mode === 'manual' && !f.selected && existing
      ? (existing.selection_required || members(existing).length > 0 || undefined)
      : undefined,
    auto_update: f.auto_update,
    refresh_interval: f.auto_update ? Math.round(f.minutes * 60) : undefined,
  }
  if (isNew.value) {
    subs.value.push({ id: f.id, ...patch })
  } else {
    if (existing) Object.assign(existing, patch)
  }
  showForm.value = false
  message.success(t('subs.saved'))
}

function members(s: Subscription): Connection[] {
  return (cfg.value.connections ?? []).filter((c) => c.subscription === s.id)
}
// Display priority without reordering the provider's connections in the draft.
function serverRows(s: Subscription) {
  const ranks = new Map(s.manual_backups?.map((id, i) => [id, i + 1]))
  const rows = members(s).map(c => ({ c, rank: c.id === s.selected ? 0 : ranks.get(c.id) }))
  if (s.mode === 'manual') rows.sort((a, b) => (a.rank ?? Infinity) - (b.rank ?? Infinity))
  return rows
}
function info(s: Subscription) {
  return status.value?.subscriptions?.[s.id]
}
function refs(s: Subscription): number {
  const c = cfg.value
  return (c.groups ?? []).filter((g) => g.target === s.id).length
    + (c.networks ?? []).filter((n) => n.target === s.id).length
    + (c.clients ?? []).filter((cl) => cl.target === s.id).length
    + (c.dns.connection === s.id ? 1 : 0)
    + (c.geoip?.download_via === s.id ? 1 : 0)
}
function remove(s: Subscription) {
  const n = refs(s)
  if (n > 0) {
    message.error(t('subs.inUse', { n }))
    return
  }
  dialog.warning({
    title: t('subs.delete'),
    content: t('subs.deleteConfirm', { name: s.name || s.id, n: members(s).length }),
    positiveText: t('subs.delete'),
    negativeText: t('common.cancel'),
    onPositiveClick: () => {
      cfg.value.connections = (cfg.value.connections ?? []).filter((c) => c.subscription !== s.id)
      cfg.value.subscriptions = subs.value.filter((x) => x.id !== s.id)
    },
  })
}
function setMode(s: Subscription, mode: SubscriptionMode) {
  updateMode(s, mode, members(s))
}
async function refresh(s: Subscription) {
  busy.value[s.id] = true
  try {
    await api.subscriptionRefresh(s.id)
    await store.load()
    await store.refreshStatus().catch(() => {})
    if (info(s)?.pending) message.info(t('subs.pending'))
    else message.success(t('subs.refreshed'))
  } catch (e) {
    message.error((e as Error).message)
  } finally {
    busy.value[s.id] = false
  }
}
// Bind the confirmation to both snapshots shown when opening the dialog.
// Apply the staged list without re-downloading from the provider.
function canApplyNow(s: Subscription, configRevision = cfg.value?.revision, pendingRevision = info(s)?.pending_revision) {
  return !!configRevision && !!pendingRevision && !busy.value[s.id] && !store.state.applying && !store.dirty.value &&
    configRevision === cfg.value?.revision && configRevision === status.value?.config_revision &&
    pendingRevision === info(s)?.pending_revision
}
function confirmApplyNow(s: Subscription) {
  const configRevision = cfg.value?.revision
  const pendingRevision = info(s)?.pending_revision
  if (!configRevision || !pendingRevision || !canApplyNow(s, configRevision, pendingRevision)) return
  dialog.warning({
    title: t('subs.applyNow'),
    content: t('subs.confirmApply'),
    positiveText: t('subs.applyNow'),
    negativeText: t('common.cancel'),
    onPositiveClick: () => applyNow(s, configRevision, pendingRevision),
  })
}
async function applyNow(s: Subscription, configRevision: string, pendingRevision: string) {
  if (!canApplyNow(s, configRevision, pendingRevision)) {
    message.error(t('subs.staleRevision'))
    await store.refreshStatus().catch(() => {})
    return
  }
  busy.value[s.id] = true
  try {
    await api.subscriptionApply(s.id, configRevision, pendingRevision)
    await store.load()
    await store.refreshStatus().catch(() => {})
    message.success(t('subs.refreshed'))
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      message.error(t('subs.staleRevision'))
      await store.refreshStatus().catch(() => {})
    } else {
      message.error((e as Error).message)
    }
  } finally {
    busy.value[s.id] = false
  }
}
// A lost or disabled manual selection blocks traffic until another server is chosen.
function manualBlocked(s: Subscription): boolean {
  if (s.disabled || s.mode !== 'manual') return false
  if (s.selection_required) return true
  const list = members(s)
  return s.selected ? !list.some((c) => c.id === s.selected && !c.disabled) : list.length > 0
}
function checkedText(iso?: string): string {
  if (!iso || iso.startsWith('0001')) return ''
  const ms = Date.parse(iso)
  return Number.isFinite(ms) ? ago(ms) : ''
}
function clockText(iso?: string): string {
  if (!iso || iso.startsWith('0001')) return ''
  const ms = Date.parse(iso)
  return Number.isFinite(ms) ? routerTimestamp(ms, 'time') : ''
}
function serverHealth(id: string) {
  return status.value?.health?.[id]
}
function pingText(id: string): string {
  const h = serverHealth(id)
  const state = healthState(h, store.state.config?.failover?.interval)
  if (state === 'up') return `${h!.latency_ms} ms`
  if (state === 'down') return t('subs.down')
  return '—'
}
function pingTitle(id: string): string {
  const h = serverHealth(id)
  if (!h) return ''
  if (h.unknown) return [t('conn.probeInconclusive'), h.probe_error ?? ''].filter(Boolean).join(' · ')
  return h.error ?? ''
}
function userinfoText(s: Subscription): string {
  const u = info(s)?.userinfo
  if (!u) return ''
  const used = (u.upload ?? 0) + (u.download ?? 0)
  const parts: string[] = []
  if (u.total && u.total > 0) parts.push(t('subs.traffic', { used: bytes(used), total: bytes(u.total) }))
  if (u.expire && u.expire > 0) parts.push(t('subs.expires', { date: routerTimestamp(u.expire * 1000, 'date') }))
  return parts.join(' · ')
}
</script>

<template>
  <div class="page-head">
    <div>
      <h1>{{ t('nav.subscriptions') }}</h1>
      <p>{{ t('subs.intro') }}</p>
    </div>
    <NButton type="primary" @click="openAdd">{{ t('subs.add') }}</NButton>
  </div>
  <NAlert type="info">{{ t('subs.applyHint') }}</NAlert>
  <p v-if="!subs.length" class="muted" style="margin-top: 12px">{{ t('subs.empty') }}</p>

  <NCard v-for="s in subs" :key="s.id" size="small" style="margin-top: 12px">
    <template #header>
      <div class="head">
        <b>{{ s.name || s.id }}</b>
        <NTag v-if="s.disabled" size="small" type="warning">{{ t('conn.disabled') }}</NTag>
      </div>
    </template>
    <template #header-extra>
      <div class="actions">
        <NSwitch size="small" :value="!s.disabled" @update:value="(v: boolean) => (s.disabled = !v)" />
        <NButton size="small" :loading="busy[s.id]" :disabled="store.dirty.value" @click="refresh(s)">{{ t('subs.refresh') }}</NButton>
        <NButton size="small" @click="openEdit(s)">{{ t('subs.edit') }}</NButton>
        <NButton size="small" type="error" ghost @click="remove(s)">{{ t('subs.delete') }}</NButton>
      </div>
    </template>

    <div class="muted url">{{ s.url }}</div>
    <div class="controls">
      <NRadioGroup size="small" :value="s.mode" @update:value="(v: SubscriptionMode) => setMode(s, v)">
        <NRadioButton value="auto">{{ t('subs.auto') }}</NRadioButton>
        <NRadioButton value="manual">{{ t('subs.manual') }}</NRadioButton>
      </NRadioGroup>
      <NCheckbox :checked="s.auto_update" @update:checked="(v: boolean) => (s.auto_update = v)">{{ t('subs.autoUpdate') }}</NCheckbox>
      <span v-if="info(s) && checkedText(info(s)!.last_check)" class="muted">{{ t('subs.lastCheck', { time: checkedText(info(s)!.last_check) }) }}</span>
      <span v-if="info(s)?.next_check && clockText(info(s)!.next_check)" class="muted">{{ t('subs.nextCheck', { time: clockText(info(s)!.next_check) }) }}</span>
      <span v-if="userinfoText(s)" class="muted">{{ userinfoText(s) }}</span>
    </div>

    <NAlert v-if="manualBlocked(s)" type="warning">{{ t('subs.manualBlocked') }}</NAlert>
    <NAlert v-if="info(s)?.error" type="error" style="margin-top: 8px">{{ info(s)!.error }}</NAlert>
    <NAlert v-if="info(s)?.pending" type="warning" style="margin-top: 8px">
      <div class="pending">
        <span>{{ t('subs.pending') }}</span>
        <NButton size="small" type="warning" :loading="busy[s.id]" :disabled="!canApplyNow(s)" @click="confirmApplyNow(s)">{{ t('subs.applyNow') }}</NButton>
      </div>
    </NAlert>

    <div class="servers">
      <div class="servers-head">{{ t('subs.servers') }}</div>
      <p v-if="s.mode === 'manual' && members(s).length" class="muted">{{ t('subs.orderHint') }}</p>
      <p v-if="!members(s).length" class="muted">{{ t('subs.noServers') }}</p>
      <div v-else class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{{ s.mode === 'manual' ? t('subs.primary') : '' }}</th>
              <th>{{ t('subs.name') }}</th>
              <th v-if="s.mode === 'manual'">{{ t('subs.backups') }}</th>
              <th>{{ t('journal.protocol') }}</th>
              <th>{{ t('conn.server') }}</th>
              <th>{{ t('subs.ping') }}</th>
              <th>{{ t('subs.use') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="{ c, rank } in serverRows(s)" :key="c.id" :class="{ off: c.disabled }">
              <td>
                <input
                  v-if="s.mode === 'manual'"
                  type="radio"
                  :name="'sub-' + s.id"
                  :aria-label="`${t('subs.primary')}: ${c.name || c.id}`"
                  :checked="s.selected === c.id"
                  :disabled="c.disabled"
                  @change="selectMember(s, c.id)"
                />
                <NTag v-if="info(s)?.active === c.id" size="small" type="success">{{ t('subs.active') }}</NTag>
              </td>
              <td>{{ c.name || c.id }}</td>
              <td v-if="s.mode === 'manual'">
                <div v-if="rank" class="actions">
                  <span>{{ rank }}</span>
                  <NButton size="small" :disabled="rank === 1" :aria-label="`${t('subs.earlier')}: ${c.name || c.id}`" @click="moveBackup(s, rank, -1)">↑</NButton>
                  <NButton size="small" :disabled="rank === s.manual_backups?.length" :aria-label="`${t('subs.later')}: ${c.name || c.id}`" @click="moveBackup(s, rank, 1)">↓</NButton>
                  <NButton size="small" :aria-label="`${t('subs.removeBackup')}: ${c.name || c.id}`" @click="removeBackup(s, c.id)">×</NButton>
                </div>
                <NButton v-else-if="rank === undefined" size="small" :disabled="!s.selected || c.disabled" @click="addBackup(s, c.id)">{{ t('subs.addBackup') }}</NButton>
              </td>
              <td>{{ protocolOf(c) }}</td>
              <td class="mono">{{ serverOf(c).host }}<span v-if="serverOf(c).port" class="muted">:{{ serverOf(c).port }}</span></td>
              <td>
                <span :class="{ ok: healthState(serverHealth(c.id), store.state.config?.failover?.interval) === 'up', bad: healthState(serverHealth(c.id), store.state.config?.failover?.interval) === 'down' }" :title="pingTitle(c.id) || undefined">{{ pingText(c.id) }}</span>
              </td>
              <td>
                <NSwitch size="small" :value="!c.disabled" @update:value="(v: boolean) => (c.disabled = !v || undefined)" />
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </NCard>

  <NModal v-model:show="showForm" preset="card" :title="isNew ? t('subs.add') : t('subs.edit')"
    :aria-label="isNew ? t('subs.add') : t('subs.edit')" style="max-width: 560px; width: calc(100vw - 32px)">
    <NForm label-placement="top" :show-feedback="false">
      <NFormItem :label="t('subs.name')" :label-props="{ for: 'subscription-name' }">
        <NInput v-model:value="form.name" :input-props="{ id: 'subscription-name' }" placeholder="My VPN" />
      </NFormItem>
      <NFormItem :label="t('subs.url')" :label-props="{ for: 'subscription-url' }">
        <NInput v-model:value="form.url" :input-props="{ id: 'subscription-url' }" placeholder="https://provider.example/sub/…" />
      </NFormItem>
      <NFormItem :label="t('subs.userAgent')" :label-props="{ for: 'subscription-user-agent' }"
        :validation-status="userAgent.error ? 'error' : undefined">
        <div class="user-agent" @paste="pasteUserAgent">
          <NInput :value="form.user_agent" @update:value="setUserAgent" placeholder="" clearable
            :input-props="{ id: 'subscription-user-agent', spellcheck: false, autocomplete: 'off',
              'aria-invalid': !!userAgent.error, 'aria-describedby': userAgentError ? 'subscription-user-agent-error' : 'subscription-user-agent-hint' }" />
          <p v-if="userAgentError" id="subscription-user-agent-error" class="hint bad" role="alert">{{ userAgentError }}</p>
          <p v-else id="subscription-user-agent-hint" class="muted hint">{{ t('subs.userAgentHint') }}</p>
        </div>
      </NFormItem>
      <NFormItem>
        <div class="row download-options">
          <NCheckbox v-model:checked="form.send_hwid">{{ t('subs.sendHWID') }}</NCheckbox>
          <NButton :loading="previewBusy" :disabled="!!userAgent.error" @click="runPreview">{{ t('subs.preview') }}</NButton>
        </div>
      </NFormItem>
      <NAlert v-if="previewError" type="error" style="margin-bottom: 12px">{{ previewError }}</NAlert>
      <div v-if="preview" class="preview-box">
        <b>{{ t('subs.previewCount', { n: preview.servers.length }) }}</b>
        <ul class="preview-list muted">
          <li v-for="(p, i) in preview.servers.slice(0, 12)" :key="i">{{ p.name || p.server }} · {{ p.protocol }}</li>
          <li v-if="preview.servers.length > 12">…</li>
        </ul>
      </div>
      <NFormItem :label="t('subs.mode')">
        <div>
          <NRadioGroup :value="form.mode" @update:value="(v: SubscriptionMode) => setFormMode(v)">
            <NRadioButton value="auto">{{ t('subs.auto') }}</NRadioButton>
            <NRadioButton value="manual">{{ t('subs.manual') }}</NRadioButton>
          </NRadioGroup>
          <p class="muted hint">{{ t('subs.modeHint') }}</p>
        </div>
      </NFormItem>
      <NFormItem :label="t('subs.autoUpdate')">
        <div class="row">
          <NCheckbox v-model:checked="form.auto_update" />
          <NInputNumber v-model:value="form.minutes" :min="1" :max="1440" :disabled="!form.auto_update" size="small" style="width: 110px" />
          <span class="muted">{{ t('subs.minutes') }}</span>
        </div>
      </NFormItem>
      <p class="muted hint">{{ t('subs.dialogHint') }}</p>
    </NForm>
    <template #footer>
      <div class="row end">
        <NButton @click="showForm = false">{{ t('common.cancel') }}</NButton>
        <NButton type="primary" :disabled="!!userAgent.error" @click="saveForm">{{ t('common.save') }}</NButton>
      </div>
    </template>
  </NModal>
</template>

<style scoped>
.head { display: flex; gap: 8px; align-items: center; }
.actions { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.url { overflow-wrap: anywhere; font-size: 12px; margin-bottom: 8px; }
.controls { display: flex; gap: 14px; align-items: center; flex-wrap: wrap; margin: 8px 0; }
.pending { display: flex; gap: 12px; align-items: center; justify-content: space-between; flex-wrap: wrap; }
.servers { margin-top: 10px; }
.servers-head { font-weight: 600; margin-bottom: 6px; }
.table-wrap { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 13px; }
th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid var(--line); white-space: nowrap; }
th { color: var(--muted); font-weight: 500; font-size: 12px; }
tr.off td { opacity: 0.55; }
.mono { font-family: var(--mono, monospace); }
.ok { color: var(--ok, #2e7d32); }
.bad { color: var(--bad, #c62828); }
.form { display: flex; flex-direction: column; gap: 12px; }
.form label { display: flex; flex-direction: column; gap: 6px; font-size: 13px; }
.row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.row.end { justify-content: flex-end; }
.user-agent, .download-options { width: 100%; }
.download-options { justify-content: space-between; }
.hint { font-size: 12px; margin: 6px 0 0; }
.preview-box { margin-bottom: 12px; font-size: 13px; }
.preview-list { margin: 4px 0 0; padding-left: 18px; max-height: 140px; overflow-y: auto; font-size: 12px; }
p { margin: 6px 0; }
</style>
