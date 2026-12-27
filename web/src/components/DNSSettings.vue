<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { NAlert, NButton, NCheckbox, NDynamicInput, NForm, NFormItem, NInput, NModal, NSelect } from 'naive-ui'
import { api } from '../api'
import { panelTokenRefusal, store, selectableConnections, selectableSubscriptions } from '../composables/store'
import { changeDNSFailure, dnsTunnelChoices, dnsTunnelError, dnsUDPOptInAvailable, dnsUDPProfileEndpoint, dnsVPNInterfaces, editDNSResolver, eligibleDoHResolver, selectDNSResolver, setDNSUDPOptIn } from '../domain/dnsSettings'
import type { DNSRecordError } from '../domain/dnsRecords'
import type { DNSProfile, DNSCheck, FeatureStatus, DNSConfig, DNSRecord, NDMSDNSStatus, RouterInterface } from '../types'
const props = defineProps<{ active: boolean }>()
const { t } = useI18n()
const cfg = computed(() => store.state.config!)
const dns = computed(() => cfg.value.dns)
// The daemon verifies which router interfaces are outbound VPNs that may carry DNS.
const interfaces = ref<RouterInterface[]>([])
const dnsVPN = computed(() => dnsVPNInterfaces(interfaces.value, cfg.value.lan))
const inventoryFailed = ref(false)
const invalidDNSConnection = computed(() => dns.value.route === 'connection' && dnsTunnelError(
  cfg.value.connections ?? [], dns.value.connection ?? '', dns.value.failure, cfg.value.subscriptions ?? [], dnsVPN.value, cfg.value.lan,
))
let inventoryRequest = 0
async function loadInterfaces() {
  const request = ++inventoryRequest
  // Verification belongs to the applied snapshot; do not keep admitting an
  // old carrier while a new LAN/WAN classification is being read.
  interfaces.value = []
  inventoryFailed.value = false
  try {
    const inventory = await api.interfaces()
    if (request !== inventoryRequest) return
    interfaces.value = inventory
    inventoryFailed.value = false
  } catch {
    if (request !== inventoryRequest) return
    interfaces.value = []
    inventoryFailed.value = true
  }
}
const ndmsDNS = ref<NDMSDNSStatus>()
const ndmsDNSLoading = ref(false)
let ndmsDNSRequest = 0
async function loadNDMSDNS() {
  const request = ++ndmsDNSRequest
  ndmsDNSLoading.value = true
  try {
    const next = await api.ndmsDNS()
    if (request !== ndmsDNSRequest) return
    ndmsDNS.value = next
  } catch {
    if (request !== ndmsDNSRequest) return
    ndmsDNS.value = { state: 'unavailable', records: [] }
  } finally {
    if (request === ndmsDNSRequest) ndmsDNSLoading.value = false
  }
}
watch([() => props.active, store.applied], ([active]) => {
  if (active) {
    void loadInterfaces()
    void loadNDMSDNS()
  } else {
    inventoryRequest++
    ndmsDNSRequest++
    ndmsDNSLoading.value = false
  }
}, { immediate: true, flush: 'sync' })
const clientIPResolver = computed(() => eligibleDoHResolver(dns.value))
const clientIPTarget = computed(() => dns.value.client_ip_upstream || clientIPResolver.value?.url)
const invalidUpstreams = store.invalidDNSUpstreams
const udpOptInAvailable = computed(() => dnsUDPOptInAvailable(dns.value))
const udpOptedIn = computed(() => udpOptInAvailable.value && dns.value.udp_fallback !== undefined)
const longResolverList = computed(() => dns.value.upstreams.filter(server => server.trim()).length > 2)
const udpError = store.dnsUDPError
const profiles = ref<DNSProfile[]>([])
const result = ref<DNSCheck>()
const status = ref<FeatureStatus>()
const busy = ref(false)
const error = ref('')
const pendingCheck = ref<string>()
const token = ref('')
const slots = [
  { index: 0, label: 'settings.primaryDNS', hint: 'settings.primaryDNSHint' },
  { index: 1, label: 'settings.secondaryDNS', hint: 'settings.secondaryDNSHint' },
] as const
const customResolver = 'custom'
const customSlots = ref(new Set<number>())
const customUDP = ref(false)
const resolverOptions = computed(() => profiles.value.flatMap((profile) => [
  { label: profile.name + ' · DoH', value: profile.doh, bootstrapIP: profile.bootstrap_ip ?? profile.ip, filtering: profile.filtering, source: profile.source },
  { label: profile.name + ' · DoT', value: profile.dot, bootstrapIP: profile.bootstrap_ip ?? profile.ip, filtering: profile.filtering, source: profile.source },
  { label: profile.name + ' · UDP', value: profile.ip, bootstrapIP: undefined, filtering: profile.filtering, source: profile.source },
]))
const udpProfileChoices = computed(() => profiles.value.flatMap(({ ip, name, filtering }) => {
  const endpoint = dnsUDPProfileEndpoint(ip)
  return endpoint ? [resolverChoice({ label: `${name} · UDP`, value: endpoint, filtering })] : []
}))
const udpChoices = computed(() => [customChoice(), ...udpProfileChoices.value])
const udpSelection = computed(() => {
  const endpoint = dns.value.udp_fallback
  if (customUDP.value) return customResolver
  if (!endpoint) return null
  return udpProfileChoices.value.some(({ value }) => value === endpoint) ? endpoint : customResolver
})
const isCustomUDP = computed(() => udpSelection.value === customResolver)
const additional = computed({
  get: () => dns.value.upstreams.slice(2),
  set: (servers: string[]) => editDNSResolver(dns.value, { upstreams: [...dns.value.upstreams.slice(0, 2), ...servers] }),
})
const bypassSources = computed({
  get: () => dns.value.bypass_sources ?? [],
  set: (sources: string[]) => {
    if (sources.length) dns.value.bypass_sources = sources
    else delete dns.value.bypass_sources
  },
})
const records = computed({
  get: () => dns.value.records ?? [],
  set: (list: DNSRecord[]) => {
    if (list.length) dns.value.records = list
    else delete dns.value.records
  },
})
const showNDMSDNS = computed(() =>
  (ndmsDNS.value !== undefined && ndmsDNS.value.state !== 'unsupported') || Boolean(dns.value.ndms_records),
)
const ndmsDNSRecords = computed(() => ndmsDNS.value?.records ?? [])
const ndmsDNSStatusText = computed(() => {
  const current = ndmsDNS.value
  if (!current) return ''
  const count = current.records.length
  if (current.state === 'unsupported') return t('settings.dnsNDMSStatus.unsupported')
  if (current.state === 'unavailable') return t('settings.dnsNDMSStatus.unavailable')
  if (current.state === 'stale') return t('settings.dnsNDMSStatus.stale', { n: count })
  return count > 0
    ? t('settings.dnsNDMSStatus.ready', { n: count })
    : t('settings.dnsNDMSStatus.empty')
})
function changeNDMSRecords(checked: boolean) {
  if (checked) dns.value.ndms_records = true
  else delete dns.value.ndms_records
}
function recordError(index: number, field: DNSRecordError['field']) {
  return store.invalidDNSRecords.value.find(error => error.index === index && error.field === field)?.reason
}
const choices = computed(() => [customChoice(), ...resolverOptions.value.map(resolverChoice)])
const selectedResolvers = computed(() => slots.map(({ index }) =>
  selectedResolversFor(dns.value.upstreams[index] ?? ''),
))

function resolverSelection(slot: 0 | 1) {
  const endpoint = dns.value.upstreams[slot]
  if (customSlots.value.has(slot) || (endpoint && !selectedResolvers.value[slot])) return customResolver
  return endpoint || null
}

function choose(slot: 0 | 1, value: string | null) {
  if (value === customResolver) {
    customSlots.value.add(slot)
    return
  }
  customSlots.value.delete(slot)
  if (value === null) {
    if (slot === 1) editDNSResolver(dns.value, { upstreams: dns.value.upstreams.filter((_, index) => index !== slot) })
    return
  }
  selectDNSResolver(dns.value, slot, value, selectedResolversFor(value)?.bootstrapIP)
}

function selectedResolversFor(endpoint: string) {
  return resolverOptions.value.find(({ value }) => value === endpoint)
}

function customChoice() {
  return { label: t('settings.customDNS'), value: customResolver }
}

function resolverChoice({ label, value, filtering }: { label: string; value: string; filtering: string }) {
  return { label: `${label} · ${t('features.filterKinds.' + filtering)}`, value }
}

function chooseUDP(value: string) {
  if (!udpOptedIn.value) return
  if (value === customResolver) {
    customUDP.value = true
  } else if (udpProfileChoices.value.some(choice => choice.value === value)) {
    customUDP.value = false
    dns.value.udp_fallback = value
  }
}

function editUDP(value: string) {
  customUDP.value = true
  dns.value.udp_fallback = value.trim()
}

watch(cfg, () => customSlots.value.clear())
watch([dns, udpOptedIn], () => { customUDP.value = false })
watch(dns, () => {
  result.value = undefined
  cancelToken()
}, { deep: true })
const conns = computed(() => dnsTunnelChoices(
  [...selectableConnections(dns.value.connection), ...selectableSubscriptions(dns.value.connection)],
  cfg.value.connections ?? [], 'direct', cfg.value.subscriptions ?? [], dnsVPN.value, cfg.value.lan))
const routes = computed(() => [
  { label: t('features.dnsLegacy'), value: '' },
  { label: t('features.dnsDirect'), value: 'direct' },
  { label: t('features.dnsTunnel'), value: 'connection', disabled: !conns.value.length && dns.value.route !== 'connection' },
])
const failures = computed(() => [
  { label: t('features.dnsStrict'), value: 'strict' },
  { label: t('features.dnsFallback'), value: 'direct' },
])
const routeHint = computed(() => ({
  connection: 'features.tunnelExplain',
  direct: 'features.directExplain',
  '': 'features.legacyExplain',
})[dns.value.route ?? ''])
const bootstrapHost = ref('')
const bootstrapIP = ref('')

function changeClientIPForwarding(checked: boolean) {
  if (checked && clientIPResolver.value) dns.value.client_ip_upstream = clientIPResolver.value.url
  else delete dns.value.client_ip_upstream
}

function addBootstrap() {
  const host = bootstrapHost.value.trim()
  const ip = bootstrapIP.value.trim()
  if (!host || !ip) return
  editDNSResolver(dns.value, { bootstrap: { ...dns.value.bootstrap, [host]: ip } })
  bootstrapHost.value = ''
  bootstrapIP.value = ''
}

function removeBootstrap(host: string) {
  const bootstrap = { ...dns.value.bootstrap }
  delete bootstrap[host]
  editDNSResolver(dns.value, { bootstrap })
}

// Reset route-specific settings when switching policies.
function changeRoute(route: DNSConfig['route']) {
  editDNSResolver(dns.value, { route })
  if (route === 'connection') {
    const strictChoices = dnsTunnelChoices(conns.value, cfg.value.connections ?? [], 'strict', cfg.value.subscriptions ?? [], dnsVPN.value, cfg.value.lan)
    dns.value.connection = strictChoices.find(({ value }) => value === dns.value.connection)?.value ?? strictChoices[0]?.value
    changeDNSFailure(dns.value, 'strict')
  } else {
    dns.value.connection = undefined
    dns.value.failure = undefined
  }
  if (route) dns.value.fallback = ''
}

function cancelToken() {
  pendingCheck.value = undefined
  token.value = ''
  error.value = ''
}

function check() {
  if (!busy.value && !invalidUpstreams.value && !udpError.value) void runCheck(JSON.stringify(cfg.value))
}

function checkWithToken() {
  const snapshot = pendingCheck.value
  const credential = token.value.trim()
  if (!snapshot || busy.value || !credential) return
  token.value = ''
  if (snapshot !== JSON.stringify(cfg.value)) {
    cancelToken()
    return
  }
  void runCheck(snapshot, credential)
}

// Probe the exact draft shown to the user without applying it or signing in.
async function runCheck(snapshot: string, oneShotToken?: string) {
  busy.value = true
  error.value = ''
  try {
    const checked = await api.checkDNS(JSON.parse(snapshot), oneShotToken)
    status.value = await api.features()
    cancelToken()
    if (snapshot === JSON.stringify(cfg.value)) result.value = checked
  } catch (err) {
    if (snapshot !== JSON.stringify(cfg.value)) {
      cancelToken()
      return
    }
    if (panelTokenRefusal(err)) {
      pendingCheck.value = snapshot
      if (oneShotToken) error.value = t('settings.dnsTokenRejected')
    } else {
      cancelToken()
      error.value = oneShotToken ? t('settings.dnsTokenCheckFailed') : (err as Error).message
    }
  } finally {
    busy.value = false
  }
}

onMounted(async () => {
  // Resolver metadata is independent of router discovery.
  try {
    profiles.value = (await api.catalog()).dns ?? []
    status.value = await api.features()
  } catch (err) {
    error.value = (err as Error).message
  }
})
</script>
<template>
  <NForm label-placement="top">
    <section class="dns-section">
      <h2>{{ t('settings.dnsServers') }}</h2>
      <div class="resolver-pair">
        <div v-for="field in slots" :key="field.index" class="resolver-field">
          <div class="resolver-label">
            <span class="resolver-order" aria-hidden="true">0{{ field.index + 1 }}</span>
            {{ t(field.label) }} <span v-if="field.index === 0" class="resolver-required" aria-hidden="true">*</span>
          </div>
          <NSelect
            :value="resolverSelection(field.index)"
            :options="choices"
            :input-props="{ 'aria-label': t(field.label), 'aria-required': field.index === 0 }"
            :placeholder="t('settings.dnsChoose')"
            :clearable="field.index === 1"
            filterable
            @update:value="choose(field.index, $event)"
          />
          <p class="hint">{{ t(field.hint) }}</p>
          <NInput
            v-if="resolverSelection(field.index) === customResolver"
            class="custom-resolver"
            :value="dns.upstreams[field.index] ?? ''"
            :input-props="{ 'aria-label': t(field.label) + ' · ' + t('settings.customDNS') }"
            placeholder="https://dns.example.com/dns-query"
            @update:value="customSlots.add(field.index); selectDNSResolver(dns, field.index, $event.trim())"
          />
        </div>
      </div>
      <p class="hint">{{ t('settings.dnsCustomHint') }}</p>
      <NAlert v-if="invalidUpstreams" type="warning" role="alert">{{ t('settings.dnsUpstreamsRequired') }}</NAlert>
    </section>
    <section class="dns-section">
      <h2>{{ t('settings.dnsRouteTitle') }}</h2>
      <NFormItem :show-label="false">
        <NSelect :input-props="{ 'aria-label': t('features.dnsRoute') }" :value="dns.route ?? ''" :options="routes" @update:value="changeRoute" />
      </NFormItem>
      <p class="hint">{{ t(routeHint) }}</p>
      <NAlert v-if="inventoryFailed" type="warning">
        {{ t('ui.routerListFailed') }}
        <NButton text @click="loadInterfaces">{{ t('ui.routerRetry') }}</NButton>
      </NAlert>
      <template v-if="dns.route === 'connection'">
        <NFormItem :label="t('features.connection')" :validation-status="invalidDNSConnection ? 'warning' : undefined"
          :feedback="invalidDNSConnection ? t('settings.dnsConnectionInvalid') : undefined">
          <NSelect v-model:value="dns.connection" :options="conns" />
        </NFormItem>
        <NFormItem :label="t('features.onFailure')">
          <NSelect :value="dns.failure" :options="failures" :input-props="{ 'aria-label': t('features.onFailure') }"
            @update:value="changeDNSFailure(dns, $event)" />
        </NFormItem>
        <NAlert v-if="!udpOptInAvailable" type="info">{{ t('features.strictExplain') }}</NAlert>
        <div v-if="udpOptInAvailable" id="dns-udp-fallback" class="dns-udp-fallback">
          <NAlert id="dns-udp-privacy" type="warning">
            {{ t('features.fallbackExplain') }}
            <p class="dns-udp-privacy-line">{{ t('settings.dnsUDPPrivacy') }}</p>
            <p v-if="longResolverList" class="dns-udp-privacy-line">{{ t('settings.dnsUDPLongList') }}</p>
          </NAlert>
          <NCheckbox
            :checked="udpOptedIn"
            aria-describedby="dns-udp-privacy"
            @update:checked="setDNSUDPOptIn(dns, $event)"
          >{{ t('settings.dnsUDPOptIn') }}</NCheckbox>
          <NFormItem v-if="udpOptedIn" :label="t('settings.dnsUDPProvider')" required
            :validation-status="udpError && !isCustomUDP ? 'error' : undefined">
            <NSelect
              :value="udpSelection"
              :options="udpChoices"
              :placeholder="t('settings.dnsChoose')"
              :input-props="{
                'aria-label': t('settings.dnsUDPProvider'),
                'aria-required': 'true',
                'aria-invalid': udpError && !isCustomUDP ? 'true' : undefined,
                'aria-describedby': !isCustomUDP ? 'dns-udp-provider-hint' : undefined,
              }"
              filterable
              @update:value="chooseUDP"
            />
            <template v-if="!isCustomUDP" #feedback>
              <span id="dns-udp-provider-hint">{{ udpError ? t(udpError) : udpSelection }}</span>
            </template>
          </NFormItem>
          <NFormItem v-if="udpOptedIn && isCustomUDP" :label="t('settings.dnsUDPEndpoint')" required
            :validation-status="udpError ? 'error' : undefined" @focusin="customUDP = true">
            <NInput
              :value="dns.udp_fallback"
              :input-props="{
                'aria-label': t('settings.dnsUDPEndpoint'),
                'aria-required': 'true',
                'aria-invalid': udpError ? 'true' : undefined,
                'aria-describedby': 'dns-udp-endpoint-hint',
                autocomplete: 'off',
                spellcheck: false,
              }"
              @update:value="editUDP"
            />
            <template #feedback>
              <span id="dns-udp-endpoint-hint">{{ t(udpError || 'settings.dnsUDPAddressHint') }}</span>
            </template>
          </NFormItem>
        </div>
      </template>
    </section>
    <section class="dns-section">
      <h2>{{ t('settings.dnsRecords') }}</h2>
      <p class="hint">{{ t('settings.dnsRecordsHint') }}</p>
      <p class="hint">{{ t('settings.dnsRecordsLimits') }}</p>
      <div v-if="showNDMSDNS" class="dns-ndms">
        <NCheckbox
          :checked="!!dns.ndms_records"
          :disabled="ndmsDNS?.state === 'unsupported' && !dns.ndms_records"
          @update:checked="changeNDMSRecords"
        >{{ t('settings.dnsNDMSRecords') }}</NCheckbox>
        <p class="hint">{{ t('settings.dnsNDMSRecordsHint') }}</p>
        <div v-if="ndmsDNSStatusText" class="dns-ndms-status">
          <p class="hint">{{ ndmsDNSStatusText }}</p>
          <NButton
            size="tiny"
            secondary
            :loading="ndmsDNSLoading"
            :disabled="ndmsDNSLoading"
            @click="loadNDMSDNS"
          >{{ t('settings.dnsNDMSRefresh') }}</NButton>
        </div>
        <details v-if="ndmsDNSRecords.length" class="dns-ndms-list">
          <summary>{{ t('settings.dnsNDMSPreview', { n: ndmsDNSRecords.length }) }}</summary>
          <ul class="dns-ndms-records">
            <li v-for="record in ndmsDNSRecords" :key="record.name" class="mono">
              {{ record.name }} → {{ record.ip }}
            </li>
          </ul>
        </details>
      </div>
      <NDynamicInput
        v-model:value="records"
        class="dns-records"
        :min="0"
        :aria-label="t('settings.dnsRecords')"
        role="group"
        :on-create="() => ({ name: '', ip: '' })"
      >
        <template #create-button-default>{{ t('settings.dnsRecordsAdd') }}</template>
        <template #default="{ value, index }: { value: DNSRecord; index: number }">
          <div class="dns-record">
            <div v-for="field in (['name', 'ip'] as const)" :key="field">
              <NInput
                :value="value[field]"
                :status="recordError(index, field) ? 'error' : undefined"
                :placeholder="field === 'name' ? 'nas.home.arpa' : '192.168.1.10'"
                :input-props="{
                  'aria-label': t(field === 'name' ? 'settings.dnsRecordName' : 'settings.dnsRecordIP', { n: index + 1 }),
                  'aria-invalid': recordError(index, field) ? 'true' : undefined,
                  'aria-describedby': recordError(index, field) ? `dns-record-${index}-${field}` : undefined,
                  autocomplete: 'off',
                  spellcheck: false,
                }"
                @update:value="records[index]![field] = $event.trim()"
              />
              <p v-if="recordError(index, field)" :id="`dns-record-${index}-${field}`" class="dns-record-error">
                {{ t(`settings.dnsRecordErrors.${recordError(index, field)}`) }}
              </p>
            </div>
          </div>
        </template>
      </NDynamicInput>
    </section>
    <details class="dns-section">
      <summary>{{ t('settings.dnsAdvanced') }}</summary>
      <div class="advanced-fields">
        <NFormItem v-if="dns.upstreams[0] && dns.upstreams[1]" :label="t('settings.additionalDNS')">
          <NDynamicInput v-model:value="additional" :min="0" placeholder="https://dns.google/dns-query" />
        </NFormItem>
        <NFormItem v-if="!dns.route" :label="t('settings.fallbackDNS')">
          <NInput v-model:value="dns.fallback" placeholder="127.0.0.1:53" />
        </NFormItem>
        <NFormItem :label="t('settings.dnsListen')"><NInput v-model:value="dns.listen" /></NFormItem>
        <ul v-if="selectedResolvers.some(Boolean)" class="resolver-sources">
          <template v-for="(resolver, index) in selectedResolvers" :key="index">
            <li v-if="resolver">
              <a :href="resolver.source" target="_blank" rel="noreferrer">{{ resolver.label }} · {{ t('features.source') }}</a>
            </li>
          </template>
        </ul>
        <h3>{{ t('features.bootstrap') }}</h3>
        <p class="hint">{{ t('features.bootstrapHint') }}</p>
        <div v-for="(ip, host) in dns.bootstrap" :key="host" class="actions">
          <span class="mono">{{ host }} → {{ ip }}</span>
          <NButton size="tiny" @click="removeBootstrap(String(host))">{{ t('common.delete') }}</NButton>
        </div>
        <div class="actions bootstrap-inputs">
          <NInput v-model:value="bootstrapHost" :input-props="{ 'aria-label': t('settings.bootstrapHost') }" placeholder="dns.google" />
          <NInput v-model:value="bootstrapIP" :input-props="{ 'aria-label': t('features.bootstrap') }" placeholder="8.8.8.8" />
          <NButton @click="addBootstrap">{{ t('common.add') }}</NButton>
        </div>
        <NCheckbox
          :checked="!!dns.client_ip_upstream"
          :disabled="!clientIPResolver && !dns.client_ip_upstream"
          aria-describedby="dns-client-ip-hint"
          @update:checked="changeClientIPForwarding"
        >{{ t('settings.dnsClientIP') }}</NCheckbox>
        <div id="dns-client-ip-hint" class="dns-client-ip-hint">
          <NAlert v-if="clientIPTarget" type="warning">{{ t('settings.dnsClientIPHint', { url: clientIPTarget }) }}</NAlert>
          <p v-else class="hint">{{ t('settings.dnsClientIPUnavailable') }}</p>
        </div>
        <NFormItem :label="t('settings.dnsBypassSources')">
          <NDynamicInput
            v-model:value="bypassSources"
            :min="0"
            :aria-label="t('settings.dnsBypassSources')"
            role="group"
            placeholder="192.0.2.53"
          >
            <template #create-button-default>{{ t('settings.dnsBypassSourcesAdd') }}</template>
          </NDynamicInput>
          <template #feedback>{{ t('settings.dnsBypassSourcesHint') }}</template>
        </NFormItem>
        <NAlert v-if="status?.demo" type="info">{{ t('settings.dnsDemo') }}</NAlert>
        <NCheckbox v-model:checked="dns.block_encrypted">{{ t('features.block853') }}</NCheckbox>
        <NCheckbox v-model:checked="dns.firefox_canary">{{ t('features.canary') }}</NCheckbox>
        <p class="hint">{{ t('features.leakLimits') }}</p>
      </div>
    </details>
    <div class="dns-check actions">
      <NAlert v-if="udpOptedIn && !pendingCheck" id="dns-udp-check-hint" type="warning">{{ t('settings.dnsUDPCheckHint') }}</NAlert>
      <NButton :loading="busy" :disabled="invalidUpstreams || !!udpError"
        :aria-describedby="udpOptedIn && !pendingCheck ? 'dns-udp-check-hint' : undefined" @click="check">{{ t('settings.dnsCheck') }}</NButton>
      <span v-if="status?.dns.route">{{ t('features.lastRoute') }}: {{ status.dns.route }}</span>
    </div>
    <NAlert v-if="result" :type="result.error ? 'warning' : 'success'">{{ result.demo ? t('features.demo') : `${result.route} · ${result.latency_ms} ms · ${result.error || 'NOERROR'}` }}</NAlert>
    <NAlert v-if="error && !pendingCheck" type="error">{{ error }}</NAlert>
    <NModal
      :show="pendingCheck !== undefined"
      preset="card"
      :title="t('settings.dnsTokenTitle')"
      :aria-label="t('settings.dnsTokenTitle')"
      :mask-closable="!busy"
      :close-on-esc="!busy"
      :closable="!busy"
      style="width: min(420px, 94vw)"
      @update:show="value => { if (!value) cancelToken() }"
    >
      <p class="hint">{{ t('settings.dnsTokenHint') }}</p>
      <NAlert v-if="udpOptedIn" id="dns-udp-token-check-hint" class="dns-udp-token-hint" type="warning">{{ t('settings.dnsUDPCheckHint') }}</NAlert>
      <form class="actions" @submit.prevent="checkWithToken">
        <NInput v-model:value="token" type="password" :placeholder="t('login.token')"
          :input-props="{ 'aria-label': t('login.token'), autocomplete: 'off' }" :disabled="busy" autofocus />
        <NAlert v-if="error" type="error" role="alert">{{ error }}</NAlert>
        <NButton type="primary" attr-type="submit" :loading="busy" :disabled="!token.trim()"
          :aria-describedby="udpOptedIn ? 'dns-udp-token-check-hint' : undefined">{{ t('settings.dnsCheck') }}</NButton>
      </form>
    </NModal>
  </NForm>
</template>
<style scoped>
.dns-section {
  padding: 24px 0;
  border-bottom: 1px solid var(--line);
}
.dns-section:first-child { padding-top: 0; }
.dns-section h2 { margin: 0 0 20px; font-size: 24px; }
.resolver-pair {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px 28px;
}
.resolver-field { width: 100%; min-width: 0; }
.resolver-label { margin-bottom: 8px; font-weight: 600; }
.resolver-required { color: var(--accent); }
.custom-resolver { margin-top: 8px; }
.resolver-sources a { color: var(--accent); }
.resolver-order {
  margin-right: 8px;
  padding: 2px 6px;
  border: 1px solid var(--line);
  border-radius: 5px;
  color: var(--muted);
  font: 12px monospace;
}
.hint { margin: 8px 0; color: var(--muted); font-size: 13px; }
.dns-client-ip-hint { overflow-wrap: anywhere; }
.advanced-fields { margin-top: 18px; max-width: 760px; }
.advanced-fields .n-checkbox { display: flex; margin: 12px 0; }
summary { cursor: pointer; font-weight: 600; }
.actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.dns-records { max-width: 760px; }
.dns-ndms { margin: 12px 0 16px; max-width: 760px; }
.dns-ndms-status { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.dns-ndms-status .hint { margin: 4px 0; }
.dns-ndms-list { margin-top: 8px; }
.dns-ndms-records { margin: 8px 0 0; padding-left: 20px; font-size: 13px; }
.dns-ndms-records li { margin: 2px 0; overflow-wrap: anywhere; }
.dns-record { display: grid; flex: 1; grid-template-columns: minmax(0, 3fr) minmax(0, 2fr); gap: 8px; min-width: 0; }
.dns-record-error { margin: 4px 0 0; color: #e78484; font-size: 12px; }
.dns-check { margin: 24px 0; }
.dns-udp-fallback { display: grid; gap: 4px; }
.dns-udp-privacy-line { margin: 8px 0 0; }
.dns-udp-token-hint { margin-bottom: 12px; }
.dns-udp-fallback .n-checkbox { min-height: 44px; justify-self: start; align-items: center; }
.dns-udp-fallback .n-form-item { width: min(100%, 430px); }
#dns-udp-check-hint { flex: 0 0 100%; }
.bootstrap-inputs .n-input { flex: 1 1 140px; }
.advanced-fields .actions { margin: 12px 0; }
.advanced-fields .mono { overflow-wrap: anywhere; }
@media (max-width: 640px) {
  .resolver-pair { grid-template-columns: 1fr; gap: 0; }
  .dns-section { padding: 18px 0; }
  .dns-record { grid-template-columns: 1fr; }
}
</style>
