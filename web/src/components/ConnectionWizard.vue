<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { onBeforeRouteLeave } from 'vue-router'
import { NAlert, NButton, useDialog } from 'naive-ui'
import { ArrowLeft, Check } from '@lucide/vue'
import { useI18n } from 'vue-i18n'
import { store } from '../composables/store'
import { api } from '../api'
import type { Connection, RouterInterface } from '../types'
import {
  classifyConnectionImport,
  connectionErrorKey,
  MAX_CONNECTION_FILE,
  suggestedConnectionName,
  type ManualFields,
} from '../domain/connectionDraft'
import { slugify } from '../utils/wgconf'
import { canUseRouterVPN, routerInterfaceName } from '../domain/routerInterface'
import PanelTokenModal from './PanelTokenModal.vue'
import WizardImportSection from './wizard/WizardImportSection.vue'
import WizardProtocolForm from './wizard/WizardProtocolForm.vue'
import WizardReviewStep from './wizard/WizardReviewStep.vue'
import WizardRouterStep from './wizard/WizardRouterStep.vue'
import WizardTypeStep from './wizard/WizardTypeStep.vue'
import { useWizardValidation } from './wizard/useWizardValidation'
import {
  createInitialFields,
  wizardInputFields,
  wizardMethods,
  wizardProtocolName,
} from './wizard/wizardSchema'

// Owns unsaved input; only a validated selected profile is added to the shared draft.
const emit = defineEmits<{ close: []; saved: [id: string] }>()
const { t } = useI18n(),
  dialog = useDialog()

const step = ref(0),
  protocol = ref('vless'),
  method = ref('manual'),
  busy = ref(false),
  error = ref(''),
  fieldError = ref(''),
  advanced = ref(false)
const routerDevice = ref<string | null>(null)
const routerInventory = ref<RouterInterface[] | null>(null)
const showAllRouterInterfaces = ref(false)
const fields = reactive<ManualFields>(createInitialFields())
const link = ref(''),
  filename = ref(''),
  fileText = ref(''),
  candidates = ref<Connection[]>([]),
  chosen = ref<number | null>(null),
  validated = ref<Connection | null>(null),
  importSection = ref<{ resetFileInput: () => void } | null>(null),
  saved = ref(false)
let fileSequence = 0
let alive = true

const canUseRouterDevice = computed(() =>
  canUseRouterVPN(
    routerInventory.value,
    routerDevice.value,
    undefined,
    store.state.config?.lan,
    showAllRouterInterfaces.value,
  ),
)
const isRouterInterface = computed(() => protocol.value === 'router-interface')
const protocolName = computed(() => wizardProtocolName(protocol.value, t))
const methods = computed(() => wizardMethods(protocol.value, t))
const methodLabel = computed(() => methods.value.find((m) => m.value === method.value)?.label ?? '')
const inputFields = computed(() => wizardInputFields(protocol.value, method.value, t))

function setField(key: string, value: string) {
  fields[key] = value
}

function selectProtocol(value: string) {
  const changed = protocol.value !== value
  protocol.value = value
  fields.protocol = value
  if (isRouterInterface.value) method.value = 'manual'
  else if (!methods.value.some((m) => m.value === method.value))
    method.value = methods.value[0]!.value
  if (changed) {
    routerDevice.value = null
    routerInventory.value = null
    showAllRouterInterfaces.value = false
    fileSequence++
    resetImport(true)
  }
  error.value = ''
  validated.value = null
}

function setShowAllRouterInterfaces(checked: boolean) {
  showAllRouterInterfaces.value = checked
  if (!canUseRouterDevice.value) routerDevice.value = null
}

function chooseRouterDevice(device: RouterInterface) {
  applyImportedName(routerInterfaceName(device))
}

let importedName = ''
let previousName = ''
function applyImportedName(name: string) {
  if (!name || (fields.name && fields.name !== importedName)) return
  importedName = name
  fields.name = name
}
function clearImportedName() {
  if (!importedName || fields.name !== importedName) return
  importedName = ''
  fields.name = ''
}

watch(
  () => fields.name,
  (v) => {
    if (v !== importedName) importedName = ''
    if (!fields.id || fields.id === slugify(previousName))
      fields.id = slugify(v)
    previousName = v
  },
)
watch(method, () => {
  candidates.value = []
  chosen.value = null
  filename.value = ''
})
watch(chosen, (index) => {
  if (index === null) return
  applyImportedName(suggestedConnectionName(candidates.value, index, filename.value))
})
watch(
  [fields, link, fileText, chosen, method, protocol, routerDevice],
  () => {
    if (step.value > 1) step.value = 1
    validated.value = null
    fieldError.value = ''
    error.value = ''
  },
  { deep: true },
)
watch(() => fields.amneziawg, () => {
  candidates.value = []
  chosen.value = null
})

const { tokenPromptOpen, tokenError, cancelTokenPrompt, retryWithToken, validate, save } =
  useWizardValidation({
    step,
    protocol,
    method,
    busy,
    error,
    fieldError,
    fields,
    link,
    fileText,
    candidates,
    chosen,
    validated,
    saved,
    routerDevice,
    isRouterInterface,
    canUseRouterDevice,
    getSeq: () => fileSequence,
    nextSeq: () => ++fileSequence,
    isAlive: () => alive,
    applyImportedName,
    onSaved: (id) => emit('saved', id),
  })

const dirty = computed(
  () =>
    !!fields.name ||
    !!link.value ||
    !!fileText.value ||
    !!fields.server ||
    !!fields.privateKey ||
    !!routerDevice.value ||
    !!fields.amneziawg,
)
function askLeave(): Promise<boolean> {
  if (saved.value || !dirty.value) return Promise.resolve(true)
  return new Promise((resolve) =>
    dialog.warning({
      title: t('ui.leaveTitle'),
      content: t('ui.leaveText'),
      positiveText: t('ui.leave'),
      negativeText: t('ui.stay'),
      onPositiveClick: () => resolve(true),
      onNegativeClick: () => resolve(false),
      onClose: () => resolve(false),
      onMaskClick: () => resolve(false),
    }),
  )
}
async function close() {
  if (await askLeave()) {
    fileSequence++
    emit('close')
  }
}
onBeforeRouteLeave(async () => await askLeave())
const beforeUnload = (event: BeforeUnloadEvent) => {
  if (dirty.value && !saved.value) {
    event.preventDefault()
    event.returnValue = ''
  }
}
onMounted(() => window.addEventListener('beforeunload', beforeUnload))
onUnmounted(() => {
  alive = false
  fileSequence++
  cancelTokenPrompt()
  window.removeEventListener('beforeunload', beforeUnload)
})

function resetFileInput() {
  importSection.value?.resetFileInput()
}
function resetImport(clearText = false) {
  candidates.value = []
  chosen.value = null
  filename.value = ''
  if (clearText) fileText.value = ''
  clearImportedName()
}
function keepError(msg: string, seq: number) {
  error.value = msg
  void nextTick(() => {
    if (alive && seq === fileSequence) error.value = msg
  })
}
// Bound file size and ignore reads superseded by another file or closing the wizard.
async function readFile(file?: File) {
  if (!file) return
  const seq = ++fileSequence
  candidates.value = []
  chosen.value = null
  filename.value = ''
  error.value = ''
  if (file.size > MAX_CONNECTION_FILE) {
    fileText.value = ''
    clearImportedName()
    keepError(t('ui.largeFile'), seq)
    resetFileInput()
    return
  }
  try {
    const text = await file.text()
    if (!alive || seq !== fileSequence) return
    const classified = classifyConnectionImport(text, file.name, protocol.value)
    const profiles = classified.kind === 'vpn'
      ? (await api.importAmnezia(classified.uri)).profiles
      : classified.profiles
    if (!alive || seq !== fileSequence) return
    if (!profiles.length) throw new Error('amnezia_unsupported_profile')
    fileText.value = text
    filename.value = file.name
    candidates.value = profiles
    chosen.value = profiles.length === 1 ? 0 : null
    applyImportedName(suggestedConnectionName(profiles, chosen.value, file.name))
  } catch (cause) {
    if (!alive || seq !== fileSequence) return
    candidates.value = []
    chosen.value = null
    filename.value = ''
    fileText.value = ''
    clearImportedName()
    keepError(t(connectionErrorKey(cause, 'ui.fileError')), seq)
  }
  if (seq === fileSequence) resetFileInput()
}
</script>

<template>
  <div class="wizard">
    <NButton text :disabled="busy" @click="close">
      <template #icon><ArrowLeft :size="18" /></template>
      {{ t('nav.connections') }}
    </NButton>
    <div class="page-head">
      <div>
        <h1>{{ t('ui.newConnection') }}</h1>
        <p>{{ t('ui.afterApply') }}</p>
      </div>
    </div>
    <ol class="steps">
      <li
        v-for="(label, i) in [t('ui.typeMethod'), t('ui.parameters'), t('ui.review')]"
        :key="i"
        :class="{ active: step === i, complete: step > i }"
      >
        <span><Check v-if="step > i" :size="18" /><template v-else>{{ i + 1 }}</template></span>
        {{ label }}
      </li>
    </ol>
    <NAlert v-if="error" type="error" style="margin-bottom: 20px" role="alert">
      {{ error }}<span v-if="fieldError && inputFields.some((f) => f.key === fieldError)">
        · {{ inputFields.find((f) => f.key === fieldError)?.label }}</span>
    </NAlert>
    <WizardTypeStep
      v-if="step === 0"
      :protocol="protocol"
      :method="method"
      :protocol-name="protocolName"
      :is-router-interface="isRouterInterface"
      :methods="methods"
      @select-protocol="selectProtocol"
      @update:method="method = $event"
      @next="step = 1"
    />
    <WizardRouterStep
      v-else-if="step === 1 && isRouterInterface"
      :protocol-name="protocolName"
      :name="fields.name"
      :router-device="routerDevice"
      :show-all="showAllRouterInterfaces"
      :can-use-router-device="canUseRouterDevice"
      :busy="busy"
      @update:name="fields.name = $event"
      @update:router-device="routerDevice = $event"
      @update:show-all="setShowAllRouterInterfaces"
      @inventory="routerInventory = $event"
      @choose="chooseRouterDevice"
      @back="step = 0"
      @validate="validate"
    />
    <div v-else-if="step === 1" class="split-view">
      <section>
        <h2>{{ protocolName }} · {{ methodLabel }}</h2>
        <WizardImportSection
          ref="importSection"
          :protocol="protocol"
          :method="method"
          :filename="filename"
          :link="link"
          :file-text="fileText"
          :amneziawg="fields.amneziawg"
          :candidates="candidates"
          :chosen="chosen"
          @file="readFile"
          @update:link="link = $event"
          @update:file-text="fileText = $event"
          @update:amneziawg="fields.amneziawg = $event"
          @update:chosen="chosen = $event"
        />
        <WizardProtocolForm
          :protocol="protocol"
          :method="method"
          :fields="fields"
          :input-fields="inputFields"
          :field-error="fieldError"
          :advanced="advanced"
          @update:field="setField"
          @update:advanced="advanced = $event"
        />
      </section>
      <aside class="detail-pane">
        <h2>{{ t('ui.fields') }}</h2>
        <p class="muted">{{ t('ui.protected') }}</p>
        <p>{{ t('ui.connectivityLater') }}</p>
        <p v-if="method === 'file' || method === 'json'" class="muted">{{ t('ui.importOnly') }}</p>
      </aside>
      <div class="wizard-actions">
        <NButton :disabled="busy" @click="step = 0">{{ t('ui.back') }}</NButton>
        <NButton
          type="primary"
          :loading="busy"
          :disabled="busy || !fields.id"
          @click="validate"
        >{{ t('ui.formatCheck') }}</NButton>
      </div>
    </div>
    <WizardReviewStep
      v-else-if="validated"
      :validated="validated"
      :filename="filename"
      :method="method"
      :is-router-interface="isRouterInterface"
      :can-use-router-device="canUseRouterDevice"
      :busy="busy"
      @back="step = 1"
      @save="save"
    />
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
  </div>
</template>

<style scoped>
.wizard {
  max-width: 1400px;
}
.page-head {
  margin-top: 12px;
}
.steps {
  display: flex;
  list-style: none;
  padding: 0 0 20px;
  margin: 20px 0;
  border-bottom: 1px solid var(--line);
  gap: 40px;
}
.steps li {
  display: flex;
  align-items: center;
  gap: 12px;
  flex: 1;
  color: var(--muted);
}
.steps li span {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 36px;
  height: 36px;
  border: 1px solid var(--line);
  border-radius: 50%;
  flex: none;
}
.steps li.active {
  color: var(--accent);
  font-weight: 650;
}
.steps li.active span {
  background: var(--accent);
  color: var(--page);
}
.steps li.complete {
  color: var(--accent);
}
h2 {
  font-size: 24px;
  margin: 0 0 16px;
}
.wizard-actions {
  grid-column: 1/-1;
  display: flex;
  justify-content: space-between;
  padding-top: 20px;
  border-top: 1px solid var(--line);
  gap: 16px;
}
@media (max-width: 720px) {
  .steps {
    gap: 8px;
    margin: 20px 0;
    padding-bottom: 20px;
  }
  .steps li {
    font-size: 12px;
    gap: 6px;
    align-items: flex-start;
    flex-direction: column;
  }
  .steps li span {
    width: 28px;
    height: 28px;
  }
  .wizard-actions {
    position: sticky;
    bottom: 0;
    background: var(--page);
    padding: 14px 0;
  }
  .wizard-actions .n-button {
    min-height: 44px;
  }
}
</style>
