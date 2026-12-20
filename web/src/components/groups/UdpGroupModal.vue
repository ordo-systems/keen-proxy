<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { NAlert, NButton, NCheckbox, NInput, NModal, NSelect } from 'naive-ui'
import { selectableTargets, store } from '../../composables/store'
import { udpPortsFromText } from '../../domain/groups'
import type { Group } from '../../types'

const props = defineProps<{
  groups: Group[]
  tproxy: boolean
  activeTab: string
}>()

const emit = defineEmits<{
  created: [group: Group]
}>()

const { t } = useI18n()

const show = ref(false)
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

function open(group?: Group & { udp_ports: [string, ...string[]] }) {
  udpGroup.value = group
  udpFakeIP.value = !!group?.fake_ip
  udpName.value = group?.name ?? t('groups.udpNew')
  udpTarget.value = group?.target ?? (udpTargetOptions.value.some(choice => choice.value === props.activeTab) ? props.activeTab : 'direct')
  udpText.value = group?.udp_ports.map(port => port.replace(/\p{White_Space}+/gu, '')).join('\n') ?? ''
  udpSubmitted.value = false
  show.value = true
}

function save() {
  udpSubmitted.value = true
  const name = udpName.value.trim()
  const ports = udpPorts.value
  const group = udpGroup.value
  if (!name || !ports || !udpTargetOptions.value.some(choice => choice.value === udpTarget.value) || store.groupRenameLocked.value) return
  if (group) {
    if (!props.groups.includes(group) || store.renameGroup(group, name) === false) return
    group.udp_ports = ports
    group.target = udpTarget.value
    if (!udpFakeIP.value) delete group.fake_ip
  } else {
    emit('created', {
      name,
      target: udpTarget.value,
      entries: [],
      udp_ports: ports,
      ...(!props.tproxy && { disabled: true }),
    })
  }
  show.value = false
}

defineExpose({ open })
</script>

<template>
  <NModal v-model:show="show" preset="card" class="group-editor"
    :title="t(udpGroup ? 'groups.udpEdit' : 'groups.udpAdd')" :aria-label="t(udpGroup ? 'groups.udpEdit' : 'groups.udpAdd')">
    <form class="group-editor-form" @submit.prevent="save">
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
        <NButton @click="show = false">{{ t('common.cancel') }}</NButton>
        <NButton type="primary" attr-type="submit" :disabled="!udpName.trim() || store.groupRenameLocked.value">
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
</style>
