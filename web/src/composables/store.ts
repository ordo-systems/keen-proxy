import { computed, reactive, ref, shallowRef, toRaw, watch } from 'vue'
import { api } from '../api'
import { ApiError } from '../apiError'
import { dnsUDPOptInAvailable, dnsUpstreamsIncomplete, validDNSUDPEndpoint } from '../domain/dnsSettings'
import { dnsRecordErrors } from '../domain/dnsRecords'
import { fakeIPActive } from '../domain/fakeIP'
import { draftReview, matchGroups } from '../domain/draftReview'
import { isLANClientIP, isLANNetworkCIDR } from '../domain/lanDiscovery'
import { hasAdditionalInterfaceRoles, legacyPrimaryRisk, primaryIngress, sameInterfaceRoles, storedLANConfirmation, strictPrimaryRemovalRisk } from '../domain/interfaceRoles'
import { openWrtScopeIssues } from '../domain/openwrtScope'
import { t } from '../i18n'
import type { Client, Config, Device, Group, RouterInterface, Status } from '../types'

// All screens edit this shared draft; Apply sends it in one daemon reload.
const state = reactive({
  config: null as Config | null,
  saved: '',
  status: null as Status | null,
  statusError: '',
  devices: [] as Device[],
  applying: false,
  error: '',
  // Set when the daemon refused Apply because it changes panel access without the token.
  tokenRequired: false,
})
const appliedConfig = computed(() => (state.saved ? (JSON.parse(state.saved) as Config) : null))
// Shared Apply can use evidence from existing Settings and Clients reads. A
// response for a previous applied config cannot establish the current risk.
const primaryInventory = shallowRef<{ applied: Config; row?: RouterInterface }>()
let inventoryRequest = 0
// Explicit renames remember which saved occurrence the editable group came
// from without persisting its review identity in the Apply payload.
const renamedGroups = shallowRef(new WeakMap<Group, string>())
let statusRequest = 0
let statusSettled = 0
let devicesRequest = 0
let pendingConfig: Promise<void> | undefined
let configGeneration = 0
let pendingApply: Promise<void> | undefined
const pendingScopeGroup = shallowRef<string>()

// Keep the removed scope outside the payload, but with the same draft across routes.
const removedOpenWrtScope = shallowRef<Config['openwrt_scope']>()
// A draft rename must not enable ordinary DNS for the still-applied scope group.
const renamedAppliedScopeGroup = shallowRef<{ applied: string; draft: string }>()
let draftSession = 0

// A client row created only by the routing editor for a discovered MAC is
// removable until it is saved or edited as a device. This provenance never
// enters the configuration payload.
const editorOnlyClients = new WeakSet<Client>()

export function markEditorOnlyClient(client: Client) {
  editorOnlyClients.add(toRaw(client))
}

export function markConfiguredClient(client: Client) {
  editorOnlyClients.delete(toRaw(client))
}

export function isEditorOnlyClient(client: Client) {
  return editorOnlyClients.has(toRaw(client))
}

const invalidDNSUpstreams = computed(() => state.config !== null && dnsUpstreamsIncomplete(
  state.config.dns.upstreams,
  state.saved ? (JSON.parse(state.saved) as Config).dns.upstreams : [],
))
const dnsUDPError = computed(() => {
  const dns = state.config?.dns
  if (dns?.udp_fallback === undefined) return
  if (!dnsUDPOptInAvailable(dns)) return 'settings.dnsUDPPolicy'
  if (!dns.udp_fallback) return 'settings.dnsUDPRequired'
  if (!validDNSUDPEndpoint(dns.udp_fallback)) return 'settings.dnsUDPInvalid'
})
const invalidDNSRecords = computed(() => dnsRecordErrors(
  state.config?.dns.records, !!state.config && fakeIPActive(state.config),
))
const invalidOpenWrtScope = computed(() => state.config !== null && openWrtScopeIssues(state.config).length !== 0)
const groupRenameLocked = computed(() => state.applying || state.tokenRequired)

export const authed = ref<boolean | null>(null)

// The serialized draft and the local identities it held when it was sent.
type DraftRequest = { sent: string; clients: Client[]; scopeGroup?: string }

// The Apply refused for lack of the panel token, kept so a token confirmation
// commits exactly what the user applied. Set together with state.tokenRequired.
const refused = shallowRef<DraftRequest>()

// Counts returns of the draft to its saved state. An Apply whose refusal
// arrives after such a return no longer describes what the user wants to
// confirm, even if newer edits made the draft dirty again.
let cleanGeneration = 0

function setRefused(request: DraftRequest | undefined) {
  refused.value = request
  state.tokenRequired = request !== undefined
}

// Remove a one-shot token from an error before the shell or a dialog shows it.
function withoutToken(e: unknown, token: string | undefined): unknown {
  if (!token || !(e instanceof Error) || !e.message.includes(token)) return e
  const message = e.message.replaceAll(token, '[redacted]')
  return e instanceof ApiError ? new ApiError(e.status, message, e.code) : new Error(message)
}

// Send one draft snapshot and reconcile the reply with edits made meanwhile.
// oneShotToken authorizes only this write after a panel access refusal.
function sendDraft(request: DraftRequest, oneShotToken?: string): Promise<void> {
  const { sent, clients: sentClients, scopeGroup } = request
  const snapshot = JSON.parse(sent) as Config
  // Compare ingress with the pre-Apply baseline, not with newer draft edits.
  const previousLAN = state.saved ? (JSON.parse(state.saved) as Config).lan : undefined
  const sessionAtApply = draftSession
  const cleanAtSend = cleanGeneration
  const applyingSaved = sent === state.saved
  // A read started before this write cannot establish a post-Apply baseline.
  configGeneration++
  pendingConfig = undefined
  state.applying = true
  pendingScopeGroup.value = scopeGroup
  state.error = ''
  // Send the same snapshot we use to check for edits when the response arrives.
  pendingApply = api.saveConfig(snapshot, oneShotToken).then((result) => {
    if (sessionAtApply !== draftSession) return
    setRefused(undefined)
    const cfg = normalize(result)
    removedOpenWrtScope.value = undefined
    const unchanged = JSON.stringify(state.config) === sent
    renamedGroups.value = new WeakMap()
    state.saved = JSON.stringify(cfg)
    if (unchanged) {
      state.config = cfg
    } else if (state.config) {
      rebaseDraft(state.config, snapshot, cfg)
    }
    // Rows included in this successful save are configured devices now.
    for (const client of sentClients) markConfiguredClient(client)
    if (!previousLAN || !sameInterfaceRoles(previousLAN, cfg.lan)) {
      void store.refreshDevices().catch(() => {}) // A failed refresh is not a failed save.
    }
    void store.refreshStatus().catch(() => {}) // A failed refresh is not a failed save.
  }).catch((raw) => {
    const e = withoutToken(raw, oneShotToken)
    if (sessionAtApply === draftSession) {
      state.error = e instanceof ApiError && e.status === 409 ? t('settings.staleConfig') : (e as Error).message
      // A token retry keeps the prompt and the refused snapshot whatever the outcome.
      // Reverting a dirty draft leaves nothing to confirm; an explicit Apply of an
      // unchanged configuration still needs confirmation if the daemon requests it.
      const confirmable = panelTokenRefusal(e) && cleanGeneration === cleanAtSend && (applyingSaved || store.dirty.value)
      if (oneShotToken === undefined) setRefused(confirmable ? request : undefined)
    }
    throw e
  }).finally(() => {
    if (sessionAtApply !== draftSession) return
    pendingApply = undefined
    pendingScopeGroup.value = undefined
    state.applying = false
  })
  return pendingApply
}

// The daemon refused an Apply because it changes panel access without the token.
// Other 403 responses, such as the address guard, cannot be fixed by a token.
export function panelTokenRefusal(e: unknown): boolean {
  return e instanceof ApiError && e.status === 403 && e.code === 'panel_token_required'
}

// Records whether the current session entered from a trusted network.
export const session = reactive({ trusted: false, network: '', ip: '' })

// Backups can remove consent but cannot introduce it or undo a pending
// revocation. Clone the preview before rebasing it onto the current revision.
function prepareBackupDraft(preview: Config): Config {
  const next = JSON.parse(JSON.stringify(preview)) as Config
  const applied = appliedConfig.value?.lan
  const draft = state.config?.lan
  const offered = Object.entries(next.lan.confirmed_lans ?? {})
  const retained = offered.filter(([name, digest]) =>
    storedLANConfirmation(applied, name) === digest && storedLANConfirmation(draft, name) === digest)
  if (retained.length) next.lan.confirmed_lans = Object.fromEntries(retained)
  else delete next.lan.confirmed_lans
  if (applied?.strict_ingress || draft?.strict_ingress || retained.length !== offered.length) next.lan.strict_ingress = true
  return next
}

// Fill optional collections in place so draft editors can mutate them safely.
// Null is inherit, same as omission. Do not invent an empty system object: that
// would make an untouched older config differ from the saved baseline.
export function normalize(c: Config): Config {
  c.connections ??= []
  c.subscriptions ??= []
  c.groups ??= []
  c.networks ??= []
  c.clients ??= []
  c.dns.upstreams ??= []
  if (c.dns.udp_fallback == null || c.dns.udp_fallback === '') delete c.dns.udp_fallback
  if (!c.dns.records?.length) delete c.dns.records
  if (!c.dns.ndms_records) delete c.dns.ndms_records
  if (c.lan.additional_interfaces?.length === 0) delete c.lan.additional_interfaces
  if (c.lan.additional_wans?.length === 0) delete c.lan.additional_wans
  if (c.lan.confirmed_lans && !Object.keys(c.lan.confirmed_lans).length) delete c.lan.confirmed_lans
  for (const g of c.groups) g.entries ??= []
  for (const preset of c.local_presets ?? []) preset.entries ??= []
  c.filters ??= { sources:[],exceptions:[] }
 c.filters.sources ??= []
 c.filters.exceptions ??= []
 c.geoip ??= { databases: [] }
 c.geoip.databases ??= []
  if (c.system == null || c.system.memory_limit_mib == null) {
    if (c.system) delete c.system.memory_limit_mib
    if (!c.system || Object.keys(c.system).length === 0) delete c.system
  }
  return c
}

// Serialize config reads because opaque revisions can establish equality, not
// order. Polls share outstanding work; an explicit load gets a fresh read.
function readConfig(load: boolean): Promise<void> {
  if (!load && pendingConfig) return pendingConfig
  const sessionAtRead = draftSession
  const generation = configGeneration
  const current = () => sessionAtRead === draftSession && generation === configGeneration
  const read = async () => {
    if (!current()) return
    let result: Config
    try {
      result = await api.config()
    } catch (e) {
      if (current()) throw e
      return
    }
    if (!current()) return
    const applied = appliedConfig.value
    if (!load && result.revision !== undefined && result.revision === applied?.revision) return
    const cfg = normalize(result)
    const saved = JSON.stringify(cfg)
    if (!load && saved === state.saved) return
    // A background revision of an ordinary config does not replace a draft-only
    // Undo. A scope applied elsewhere supersedes any such pending draft.
    if (cfg.openwrt_scope && !applied?.openwrt_scope) removedOpenWrtScope.value = undefined
    // A dirty draft keeps its own base: only a successful Apply can rebase it.
    const dirty = store.dirty.value
    // When the saved groups catch up, their names supersede earlier rename claims.
    if (!dirty || JSON.stringify(cfg.groups) === JSON.stringify(state.config?.groups)) {
      renamedGroups.value = new WeakMap()
    }
    if (!dirty) state.config = cfg
    state.saved = saved
    if (load) {
      state.error = ''
      authed.value = true
      void store.refreshStatus().catch(() => {}) // refreshStatus exposes the warning.
      void store.refreshDevices().catch(() => {})
    }
  }
  // Do not sample config while a PUT is in flight. Its reply describes that
  // particular commit, not necessarily the latest config a GET can observe.
  const after = pendingConfig ?? pendingApply
  const pending = (after ? after.then(read, read) : read()).finally(() => {
    if (pendingConfig === pending) pendingConfig = undefined
  })
  return pendingConfig = pending
}

// Keep the canonical fields unless the user edited them after send. If both
// sides changed a field differently, leave the whole draft on its old token.
function rebaseDraft(draft: Config, sent: Config, canonical: Config) {
  const keys = new Set([...Object.keys(sent), ...Object.keys(canonical)] as (keyof Config)[])
  const adopt: (keyof Config)[] = []
  for (const key of keys) {
    if (key === 'revision') continue
    const base = JSON.stringify(sent[key])
    const saved = JSON.stringify(canonical[key])
    if (saved === base) continue
    const edited = JSON.stringify(draft[key])
    if (edited === base) adopt.push(key)
    else if (edited !== saved) return
  }
  for (const key of adopt) {
    if (Object.hasOwn(canonical, key)) Reflect.set(draft, key, canonical[key])
    else Reflect.deleteProperty(draft, key)
  }
  if (canonical.revision === undefined) delete draft.revision
  else draft.revision = canonical.revision
}

// Owns the editable draft, last saved snapshot, and daemon status.
export const store = {
  state,
  dirty: computed(() => state.config !== null && JSON.stringify(state.config) !== state.saved),
  applied: appliedConfig,
  review: computed(() => draftReview(appliedConfig.value, state.config,
    group => renamedGroups.value.get(toRaw(group)), t)),
  legacyIngressWarning: computed(() => {
    const applied = appliedConfig.value
    const draft = state.config?.lan
    if (!applied || !draft) return
    const row = primaryInventory.value?.applied === applied ? primaryInventory.value.row : undefined
    const adding = hasAdditionalInterfaceRoles(draft)
    const risk = adding ? legacyPrimaryRisk(applied.lan, draft, row) : strictPrimaryRemovalRisk(applied.lan, draft, row)
    if (risk) return { risk, name: primaryIngress(draft), transition: adding ? 'add' : 'remove' }
  }),
  async readInterfaceInventory() {
    const applied = appliedConfig.value
    const request = ++inventoryRequest
    primaryInventory.value = undefined
    const rows = await api.interfaces()
    if (applied && applied === appliedConfig.value && request === inventoryRequest) {
      primaryInventory.value = { applied, row: rows.find(row => row.name === primaryIngress(applied.lan)) }
    }
    return rows
  },
  invalidDNSUpstreams,
  dnsUDPError,
  invalidDNSRecords,
  invalidOpenWrtScope,
  groupRenameLocked,
  canUndoOpenWrtScopeRemoval: computed(() => !!removedOpenWrtScope.value && !state.config?.openwrt_scope),

  scopeGroupState(name: string): 'applied' | 'appliedOnly' | 'draft' | undefined {
    if (!name) return
    const draft = state.config?.openwrt_scope?.group === name
    const saved = appliedConfig.value?.openwrt_scope?.group
    const rename = renamedAppliedScopeGroup.value
    const applied = saved === name || (rename && rename.applied === saved && rename.draft === name)
    if (applied) return draft ? 'applied' : 'appliedOnly'
    // The sent scope can become active even if the group selection has since changed.
    if (draft || pendingScopeGroup.value === name || refused.value?.scopeGroup === name) return 'draft'
  },

  renameGroup(group: Group, name: string) {
    // A rename must not separate the protected group from the snapshot being saved.
    if (groupRenameLocked.value) return false
    const config = state.config
    if (!config?.groups?.includes(group) || group.name === name) return
    const previous = group.name
    const raw = toRaw(group)
    const renamed = renamedGroups.value
    const original = matchGroups(appliedConfig.value?.groups ?? [], config.groups,
      item => renamed.get(toRaw(item))).get(group)
    if (original === undefined) renamed.delete(raw)
    else renamed.set(raw, original)
    const scope = config.openwrt_scope
    const undo = removedOpenWrtScope.value
    const saved = appliedConfig.value?.openwrt_scope?.group
    const scopeState = store.scopeGroupState(previous)
    if (saved && (scopeState === 'applied' || scopeState === 'appliedOnly')) {
      renamedAppliedScopeGroup.value = name === saved ? undefined : { applied: saved, draft: name }
    }
    if (scope?.group === previous) scope.group = name
    if (undo?.group === previous) removedOpenWrtScope.value = { ...undo, group: name }
    group.name = name
  },

  validateDraftEdit(candidate: Config, oneShotToken?: string) {
    // An unfinished scope must not block staging its tunnel or group rules.
    // The server validates the candidate, and Apply always sends the full draft.
    const unfinished = invalidOpenWrtScope.value && openWrtScopeIssues(candidate).length !== 0
    return api.validateConfig(unfinished ? { ...candidate, openwrt_scope: undefined } : candidate, oneShotToken)
  },

  configureOpenWrtScope() {
    const config = state.config
    if (!config || config.openwrt_scope || appliedConfig.value?.openwrt_scope || state.applying || state.tokenRequired) return
    removedOpenWrtScope.value = undefined
    config.openwrt_scope = {
      ingress: '', group: '', dns_listen: '', dns_upstream: '', tcp_port: 0, reply_mark: 0,
    }
  },

  removeOpenWrtScope() {
    const config = state.config
    if (!config?.openwrt_scope || state.applying || state.tokenRequired) return
    removedOpenWrtScope.value = { ...config.openwrt_scope }
    // Omit the field from JSON without changing its position if undone.
    config.openwrt_scope = undefined
  },

  undoOpenWrtScopeRemoval() {
    const config = state.config
    if (!config || config.openwrt_scope || !removedOpenWrtScope.value || state.applying || state.tokenRequired) return
    config.openwrt_scope = removedOpenWrtScope.value
    removedOpenWrtScope.value = undefined
  },

  // Replace only the draft; the saved snapshot remains the dirty-state baseline.
  setDraft(c: Config, { preserveUndo = false } = {}) {
    if (state.applying) return
    if (!preserveUndo) c = prepareBackupDraft(c)
    // Backup previews may omit the runtime token; staging one is still an edit
    // to the current draft, not permission to overwrite a newer saved config.
    const revision = state.config?.revision
    if (revision !== undefined) c.revision = revision
    // Preset previews continue the same draft; imported backups replace it.
    if (!preserveUndo) {
      renamedAppliedScopeGroup.value = undefined
      renamedGroups.value = new WeakMap()
    } else {
      // Staging a preset clones existing groups in place and may append one.
      // Transfer only known renames, never the identity of a new group.
      const renamed = renamedGroups.value
      state.config?.groups?.forEach((group, index) => {
        const original = renamed.get(toRaw(group))
        const next = c.groups?.[index]
        if (original !== undefined && next?.name === group.name) renamed.set(toRaw(next), original)
      })
    }
    const undo = preserveUndo && !c.openwrt_scope ? removedOpenWrtScope.value : undefined
    const pendingUDP = preserveUndo && state.config?.dns.udp_fallback === ''
    const next = normalize(c)
    if (pendingUDP && next.dns.udp_fallback === undefined && dnsUDPOptInAvailable(next.dns)) next.dns.udp_fallback = ''
    if (undo) {
      // The preview omits the removed field. Keep its draft position so Undo
      // can return to the exact saved serialization, even after staging a preset.
      const withSlot = { ...state.config, ...next }
      for (const key of Object.keys(withSlot)) {
        if (key !== 'openwrt_scope' && !Object.hasOwn(next, key)) Reflect.deleteProperty(withSlot, key)
      }
      state.config = withSlot
    } else {
      state.config = next
    }
    removedOpenWrtScope.value = undo
    state.error = ''
  },

  // Explicit logout clears private snapshots and invalidates their pending replies.
  resetDraft() {
    draftSession++
    pendingConfig = undefined
    pendingApply = undefined
    pendingScopeGroup.value = undefined
    devicesRequest++
    inventoryRequest++
    primaryInventory.value = undefined
    statusSettled = ++statusRequest
    state.applying = false
    removedOpenWrtScope.value = undefined
    renamedAppliedScopeGroup.value = undefined
    renamedGroups.value = new WeakMap()
    state.config = null
    state.saved = ''
    state.error = ''
    setRefused(undefined)
    state.status = null
    state.statusError = ''
    state.devices = []
  },

  load() {
    return readConfig(true)
  },

  async loadSession(open = false) {
    const sessionAtLoad = draftSession
    const s = await api.session(open)
    if (sessionAtLoad !== draftSession) return s
    session.trusted = s.trusted
    session.network = s.network ?? ''
    session.ip = s.ip
    return s
  },

  async refreshStatus() {
    const request = ++statusRequest
    try {
      const status = await api.status()
      if (request < statusSettled) return
      statusSettled = request
      state.status = status
      state.statusError = ''
    } catch (e) {
      if (request > statusSettled) {
        statusSettled = request
        state.statusError = e instanceof Error ? e.message : String(e)
      }
      throw e
    }
  },

  async refreshDevices() {
    const request = ++devicesRequest
    const devices = await api.devices()
    // A response that started earlier must not overwrite a newer snapshot.
    if (request !== devicesRequest) return
    state.devices = devices
  },

  // Pull background commits (for example feed materialization) into the panel.
  syncConfig() {
    return readConfig(false)
  },

  // Force a fresh applied-config read after any in-flight background poll settles.
  async refreshAppliedConfig() {
    await pendingConfig?.catch(() => {})
    return readConfig(false)
  },

  // A URL refresh may commit a new revision. Never start one on top of unsaved edits.
  async refreshNativeRuleSet(id: string, token?: string): Promise<boolean> {
    if (store.dirty.value || state.applying || state.tokenRequired) return false
    await api.refreshNativeRuleSet(id, token)
    // Let any pre-commit read finish before pulling the new baseline.
    await pendingConfig?.catch(() => {})
    await readConfig(false).catch(() => {})
    return true
  },

  // Advance the saved baseline on success, without overwriting edits made after send.
  apply(): Promise<void> {
    if (pendingApply) return pendingApply
    if (!state.config || state.applying) return Promise.resolve()
    if (invalidDNSUpstreams.value) return Promise.reject(new Error(t('settings.dnsUpstreamsRequired')))
    if (dnsUDPError.value) return Promise.reject(new Error(t(dnsUDPError.value)))
    if (invalidDNSRecords.value.length) return Promise.reject(new Error(t('settings.dnsRecordsInvalid')))
    if (invalidOpenWrtScope.value) return Promise.reject(new Error(t('openwrtScope.invalidDraft')))
    const invalidNetwork = state.config.networks?.findIndex(network => !isLANNetworkCIDR(network.cidr)) ?? -1
    if (invalidNetwork !== -1) return Promise.reject(new Error(`networks[${invalidNetwork}].cidr: ${t('clients.invalidNetworkCIDR')}`))
    const invalidClient = state.config.clients?.findIndex(client => !isLANClientIP(client.ip)) ?? -1
    if (invalidClient !== -1) return Promise.reject(new Error(`clients[${invalidClient}].ip: ${t('clients.invalidStaticIPv4')}`))
    return sendDraft({
      sent: JSON.stringify(state.config),
      clients: state.config.clients ? [...state.config.clients] : [],
      scopeGroup: state.config.openwrt_scope?.group,
    })
  },

  // Send the refused snapshot again with a one-shot token. Edits made after
  // that Apply stay in the draft, and no session is created, so the next
  // protected change asks again.
  applyWithToken(token: string): Promise<void> {
    if (pendingApply) return pendingApply
    if (!refused.value) return Promise.reject(new Error('no refused Apply to confirm'))
    return sendDraft(refused.value, token.trim())
  },

  // Close the token prompt; the draft stays for later Apply or Discard.
  cancelTokenPrompt() {
    setRefused(undefined)
  },

  // Restore a fresh copy of the last saved configuration.
  discard() {
    if (state.applying) return
    removedOpenWrtScope.value = undefined
    renamedAppliedScopeGroup.value = undefined
    renamedGroups.value = new WeakMap()
    if (state.saved) state.config = JSON.parse(state.saved)
    state.error = ''
    setRefused(undefined)
  },
}

watch(() => appliedConfig.value?.openwrt_scope?.group, () => {
  renamedAppliedScopeGroup.value = undefined
}, { flush: 'sync' })

// A confirmation belongs to unsaved edits: once the draft matches the saved
// configuration again, drop it so a later edit cannot revive it.
watch(store.dirty, (dirty) => {
  if (dirty) return
  cleanGeneration++
  setRefused(undefined)
}, { flush: 'sync' })

// Route choices include configured connections, subscriptions, and built-in actions.
export const targets = computed(() => {
  const conns = (state.config?.connections ?? []).filter((c) => !c.subscription).map((c) => ({ label: c.name || c.id, value: c.id }))
  const subs = (state.config?.subscriptions ?? []).map((s) => ({ label: s.name || s.id, value: s.id }))
  return [...conns, ...subs, { label: t('target.direct'), value: 'direct' }, { label: t('target.block'), value: 'block' }]
})

// Resolve built-in and configured targets, preserving unknown IDs for display.
export function targetLabel(id: string | undefined): string {
  if (!id) return '—'
  if (id === 'direct') return t('target.direct')
  if (id === 'block') return t('target.block')
  const c = state.config?.connections?.find((x) => x.id === id)
  if (c) return c.name || c.id
  const s = state.config?.subscriptions?.find((x) => x.id === id)
  return s ? s.name || s.id : id
}

function connectionChoice(id: string, name: string, disabled: boolean) {
  return { value: id, label: disabled ? t('groups.disabledChoice', { name }) : name }
}

// New choices exclude disabled profiles and subscription members, which are
// managed on the Subscriptions screen. The current reference stays visible.
export function selectableConnections(current?: string | null) {
  return (state.config?.connections ?? [])
    .filter((connection) => !connection.subscription || connection.id === current)
    .filter((connection) => !connection.disabled || connection.id === current)
    .map((connection) => connectionChoice(connection.id, connection.name || connection.id, !!connection.disabled))
}

// Subscription choices for routing targets; disabled feeds stay visible when referenced.
export function selectableSubscriptions(current?: string | null) {
  return (state.config?.subscriptions ?? [])
    .filter((sub) => !sub.disabled || sub.id === current)
    .map((sub) => connectionChoice(sub.id, sub.name || sub.id, !!sub.disabled))
}

export function selectableTargets(current?: string | null, allowBlock = true): { label: string; value: string; disabled?: boolean }[] {
  return [
    ...selectableConnections(current),
    ...selectableSubscriptions(current),
    { label: t('target.direct'), value: 'direct' },
    allowBlock
      ? { label: t('target.block'), value: 'block' }
      : { label: t('nativeSRS.blockUnavailable'), value: 'block', disabled: true },
  ]
}

export const modeOptions = computed(() => [
  { label: t('mode.split'), value: 'split' },
  { label: t('mode.full'), value: 'full' },
  { label: t('mode.off'), value: 'off' },
])
