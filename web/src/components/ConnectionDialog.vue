<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import { NModal, NCard, NTabs, NTabPane, NInput, NButton, NForm, NFormItem, NSelect, NAlert, NSpace, useMessage, type SelectOption } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { api } from '../api'
import { store } from '../composables/store'
import type { Connection, LinkPreview, RouterInterface } from '../types'
import { slugify, wireGuardToConf } from '../utils/wgconf'
import { connectionErrorKey, createTokenValidationGate, DRAFT_CHANGED, detourChoices, detourSourceError, editedConnection, hasDetourDependents, importConnections, manualConnection, parseEditedRawProfile, stageConnectionEdit } from '../domain/connectionDraft'
import { boundRouterInterface, canUseRouterVPN, editRouterInterface } from '../domain/routerInterface'
import { protocolOf } from '../utils/conn'
import PanelTokenModal from './PanelTokenModal.vue'
import RouterInterfaceSelect from './RouterInterfaceSelect.vue'

// Edit a local form copy so cancellation leaves the shared draft unchanged.
const props = defineProps<{ show: boolean; edit?: Connection | null }>()
const emit = defineEmits<{ (e: 'update:show', v: boolean): void }>()
const message = useMessage()
const { t } = useI18n()

const tab = ref<'link' | 'wireguard' | 'amneziawg' | 'singbox'>('link')
const name = ref('')
const id = ref('')
const idTouched = ref(false)
const link = ref('')
const wgText = ref('')
const awgText = ref('')
const busy = ref(false)
const sbText = ref('')
const preview = ref<LinkPreview | null>(null)
const previewError = ref('')
const error = ref('')
const revealed = ref(false)
const detour = ref('')
const isEdit = computed(() => !!props.edit)
const configuredDevice = computed(() => props.edit && boundRouterInterface(props.edit))
const routerDevice = ref<string | null>(null)
const routerInventory = ref<RouterInterface[] | null>(null)
const canUseRouterDevice = computed(() => !configuredDevice.value ||
  canUseRouterVPN(routerInventory.value, routerDevice.value, configuredDevice.value, store.state.config?.lan))

const detourSource = computed(() => {
  if (configuredDevice.value || props.edit?.subscription) return
  try {
    return build()
  } catch {
    // The form is not ready to offer a carrier.
  }
})
const canEditDetour = computed(() => {
  const source = detourSource.value
  return source !== undefined && (!detourSourceError(source) || !detourSourceError(source, 'router'))
})
const connections = computed(() => store.state.config?.connections ?? [])
const detourBlocked = computed(() =>
  hasDetourDependents(connections.value, props.edit?.id ?? id.value.trim()))
const carrierName = computed(() => {
  const carrier = connections.value.find((c) => c.id === detour.value)
  return carrier?.name || detour.value
})
const detourOptions = computed(() => {
  const source = detourSource.value
  const options: SelectOption[] = source
    ? detourChoices(connections.value, props.edit?.id ?? source.id, props.edit?.detour, source)
      .filter((c) => c.id !== id.value.trim())
      .map((c) => {
        const device = boundRouterInterface(c)
        const kind = device ? `${t('ui.routerConnection')} (${device})` : protocolOf(c)
        const name = `${c.name || c.id} · ${kind}`
        return { value: c.id, label: c.disabled ? t('groups.disabledChoice', { name }) : name }
      })
    : []
  // Keep the current value visible after an incompatible edit or a change to the draft.
  if (detour.value && !options.some((option) => option.value === detour.value)) {
    options.push({ value: detour.value, label: t('dialog.detourUnavailable', { name: carrierName.value }), disabled: true })
  }
  return [{ value: '', label: t('dialog.detourNone') }, ...options]
})

let saveGeneration = 0
let committed = false
const tokenGate = createTokenValidationGate<void>()
const tokenPromptOpen = ref(false)
const tokenError = ref('')

function cancelTokenPrompt() {
  tokenGate.cancel()
  tokenPromptOpen.value = false
  tokenError.value = ''
}

onUnmounted(() => {
  saveGeneration++
  cancelTokenPrompt()
})
watch(() => props.show, (open) => {
  routerInventory.value = null
  cancelTokenPrompt()
  if (!open) {
    saveGeneration++
    return
  }
  committed = false
  error.value = ''
  revealed.value = false
  preview.value = null
  previewError.value = ''
  const c = props.edit
  routerDevice.value = configuredDevice.value || null
  name.value = c?.name ?? ''
  id.value = c?.id ?? ''
  idTouched.value = !!c
  detour.value = c?.detour ?? ''
  link.value = c?.link ?? ''
  wgText.value = c?.wireguard ? wireGuardToConf(c.wireguard) : ''
  awgText.value = c?.amneziawg ?? ''
  sbText.value = c?.outbound || c?.endpoint
    ? JSON.stringify({ [c.outbound ? 'outbound' : 'endpoint']: c.outbound ?? c.endpoint }, null, 2)
    : ''
  tab.value = c?.type === 'amneziawg' ? 'amneziawg' : c?.type === 'wireguard' ? 'wireguard' : c?.type === 'singbox' ? 'singbox' : 'link'
  if (link.value) checkLink()
})

watch(name, (v) => {
  if (!idTouched.value) id.value = slugify(v)
})

let seq = 0
// Ignore older preview responses after a newer request has started.
async function checkLink() {
  const my = ++seq
  preview.value = null
  previewError.value = ''
  if (!link.value.trim()) return
  try {
    const p = await api.parseLink(link.value)
    if (my !== seq) return
    preview.value = p
    if (!name.value && p.name) name.value = p.name
  } catch (e) {
    if (my === seq) previewError.value = (e as Error).message
  }
}

function build(): Connection {
  if (props.edit && configuredDevice.value) return editRouterInterface(props.edit, name.value, routerDevice.value)
  const base = { id: id.value.trim(), name: name.value.trim() || id.value.trim() }
  if (tab.value === 'link') {
    const l = link.value.trim()
    return { ...base, type: 'link', link: l }
  }
  if (tab.value === 'amneziawg')
    return { ...manualConnection({ protocol: 'amneziawg', id: base.id, name: base.name, amneziawg: awgText.value }), ...base }
  if (tab.value === 'wireguard')
    return { ...importConnections(wgText.value, 'profile.conf')[0]!, ...base }
  return { ...base, type: 'singbox', ...parseEditedRawProfile(sbText.value) }
}

function formValues() {
  return [id.value, name.value, tab.value, link.value, wgText.value, awgText.value, sbText.value, routerDevice.value, detour.value]
}

// Validate a copied draft before replacing or appending the profile. Apply stays separate.
async function save() {
  if (busy.value || committed || !canUseRouterDevice.value) return
  busy.value = true
  error.value = ''
  const generation = ++saveGeneration
  const edit = props.edit
  const config = store.state.config
  const form = formValues()
  try {
    const conn = editedConnection(edit, build(), detour.value)
    if (tab.value === 'amneziawg' && awgText.value.trim().startsWith('vpn://')) {
      error.value = t('ui.awgWizardOnly')
      return
    }
    if (!(configuredDevice.value && conn.id === edit?.id) && !/^[a-z0-9][a-z0-9_-]*$/.test(conn.id)) {
      error.value = t('dialog.errId')
      return
    }
    if (conn.id === 'direct' || conn.id === 'block') {
      error.value = t('dialog.errReserved')
      return
    }
    if (!config) throw new Error(DRAFT_CHANGED)
    const list = config.connections ?? []
    if (list.some((c) => c.id === conn.id && c !== edit)) {
      error.value = t('dialog.errDup', { id: conn.id })
      return
    }
    const isCurrent = () =>
      generation === saveGeneration && props.show && props.edit === edit &&
      store.state.config === config && canUseRouterDevice.value &&
      formValues().every((value, i) => value === form[i])
    const result = await tokenGate.run((oneShotToken) =>
      stageConnectionEdit(config, edit, conn, store.validateDraftEdit, isCurrent, oneShotToken),
    )
    if (!props.show || generation !== saveGeneration || result.status === 'stale') return
    if (result.status === 'token_required') {
      tokenError.value = ''
      tokenPromptOpen.value = true
      return
    }
    committed = true
    message.info(t('dialog.added'))
    emit('update:show', false)
  } catch (e) {
    if (props.show && generation === saveGeneration && props.edit === edit) error.value = t(connectionErrorKey(e))
  } finally {
    busy.value = false
  }
}

async function retryWithToken(credential: string) {
  if (busy.value || committed) return
  const generation = saveGeneration
  const edit = props.edit
  busy.value = true
  tokenError.value = ''
  try {
    const result = await tokenGate.retry(credential)
    if (!props.show || generation !== saveGeneration) return
    if (result.status === 'token_required') {
      tokenError.value = t('dialog.tokenRejected')
      return
    }
    tokenPromptOpen.value = false
    if (result.status === 'ok') {
      committed = true
      message.info(t('dialog.added'))
      emit('update:show', false)
    }
  } catch (e) {
    tokenPromptOpen.value = false
    if (props.show && generation === saveGeneration && props.edit === edit) error.value = t(connectionErrorKey(e))
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <NModal :show="show" @update:show="emit('update:show', $event)">
    <NCard :title="isEdit ? t('dialog.editTitle') : t('conn.new')" style="width: min(720px, 96vw)" closable @close="emit('update:show', false)">
      <NForm label-placement="top">
        <NSpace :wrap="false" style="width: 100%">
          <NFormItem :label="t('dialog.name')" style="flex: 1">
            <NInput v-model:value="name" :disabled="!!configuredDevice && busy" :placeholder="t('dialog.namePlaceholder')" />
          </NFormItem>
          <NFormItem v-if="!configuredDevice" :label="t('dialog.id')" style="width: 220px">
            <NInput v-model:value="id" placeholder="fi" @input="idTouched = true" />
          </NFormItem>
        </NSpace>
      </NForm>

      <RouterInterfaceSelect
        v-if="configuredDevice && show"
        v-model:value="routerDevice"
        :retained="configuredDevice"
        :disabled="busy"
        @inventory="routerInventory = $event"
      />
      <NButton v-if="isEdit && !configuredDevice" block @click="revealed=!revealed">{{revealed?t('ui.hide'):t('ui.reveal')}}</NButton>
      <p v-if="isEdit && !configuredDevice && !revealed" class="hint">{{t('ui.secret')}}</p>
      <NTabs v-if="!configuredDevice && (!isEdit || revealed)" v-model:value="tab" type="segment" animated>
        <NTabPane name="link" :tab="t('conn.link')">
          <NInput
            v-model:value="link"
            type="textarea"
            :autosize="{ minRows: 3, maxRows: 6 }"
            placeholder="vless://… vmess://… trojan://… ss://… hysteria2://… tuic://… anytls://… socks5://… tt://?…"
            class="mono"
            @blur="checkLink"
          />
          <div class="hint">{{ t('dialog.linkHint') }}</div>
          <NAlert v-if="previewError" type="error" :show-icon="false" style="margin-top: 10px">{{ previewError }}</NAlert>
          <div v-if="preview" class="preview">
            <span class="pill ok">{{ preview.protocol }}</span>
            <span class="mono">{{ preview.server }}<template v-if="preview.port">:{{ preview.port }}</template></span>
            <span v-if="preview.tls" class="pill dim">TLS</span>
            <span v-if="preview.addresses" class="mono muted">{{ preview.addresses.join(', ') }}</span>
          </div>
          <div v-if="!preview && link" style="margin-top: 10px">
            <NButton size="small" @click="checkLink">{{ t('dialog.checkLink') }}</NButton>
          </div>
        </NTabPane>
        <NTabPane name="wireguard" tab="WireGuard (.conf)">
          <NInput
            v-model:value="wgText"
            type="textarea"
            :autosize="{ minRows: 10, maxRows: 16 }"
            class="mono"
            placeholder="[Interface]&#10;PrivateKey = …&#10;Address = 10.13.13.2/32&#10;&#10;[Peer]&#10;PublicKey = …&#10;Endpoint = 203.0.113.10:51820&#10;AllowedIPs = 0.0.0.0/0"
          />
          <div class="hint">{{ t('dialog.wgHint') }}</div>
          <div class="hint">{{ t('ui.confPolicy') }}</div>
          <div class="hint">{{ t('ui.wgPortPolicy') }}</div>
        </NTabPane>
        <NTabPane name="amneziawg" tab="AmneziaWG (.conf)">
          <NInput
            v-model:value="awgText"
            type="textarea"
            :autosize="{ minRows: 10, maxRows: 16 }"
            :input-props="{ autocomplete: 'off', spellcheck: false }"
            class="mono"
            :placeholder="t('ui.awgProfile')"
          />
          <div class="hint">{{ t('ui.awgHint') }}</div>
          <div class="hint">{{ t('ui.confPolicy') }}</div>
        </NTabPane>
        <NTabPane name="singbox" tab="sing-box JSON">
          <NInput
            v-model:value="sbText"
            type="textarea"
            :autosize="{ minRows: 10, maxRows: 18 }"
            class="mono"
            placeholder='{"type": "shadowtls", "server": "…", "server_port": 443, …}'
          />
          <div class="hint">{{ t('dialog.sbHint') }}</div>
        </NTabPane>
      </NTabs>

      <NForm v-if="canEditDetour || detour" label-placement="top" style="margin-top: 12px">
        <NFormItem :label="t('dialog.detour')">
          <NSelect v-model:value="detour" :options="detourOptions" :disabled="busy || (detourBlocked && !detour)" :aria-label="t('dialog.detour')" />
          <template #feedback>
            <div v-if="detour">{{ t('dialog.detourRoute', { carrier: carrierName, source: name.trim() || id.trim() }) }}</div>
            {{ t(detourBlocked ? 'dialog.errDetourChain' : 'dialog.detourHint') }}
          </template>
        </NFormItem>
      </NForm>

      <NAlert v-if="error" type="error" :show-icon="false" style="margin-top: 12px">{{ error }}</NAlert>
      <template #footer>
        <NSpace justify="end">
          <NButton :disabled="busy" @click="emit('update:show', false)">{{ t('common.cancel') }}</NButton>
          <NButton type="primary" :disabled="!id || busy || !canUseRouterDevice" :loading="busy" @click="save">{{ isEdit ? t('common.save') : t('common.add') }}</NButton>
        </NSpace>
      </template>
    </NCard>
  </NModal>
  <PanelTokenModal
    :show="tokenPromptOpen"
    :busy="busy"
    :error="tokenError"
    :title="t('dialog.tokenTitle')"
    :hint="t('dialog.tokenHint')"
    :submit-label="t('dialog.tokenSubmit')"
    @submit="retryWithToken"
    @cancel="cancelTokenPrompt"
  />
</template>

<style scoped>
.hint {
  font-size: 12px;
  color: var(--muted);
  margin-top: 8px;
}
.preview {
  display: flex;
  gap: 10px;
  align-items: center;
  flex-wrap: wrap;
  margin-top: 10px;
}
</style>
