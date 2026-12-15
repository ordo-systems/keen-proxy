<script setup lang="ts">
import { computed, ref } from 'vue'
import { NAlert, NButton, NCard, NCheckbox, NInput, NModal } from 'naive-ui'
import { Network } from '@lucide/vue'
import { useI18n } from 'vue-i18n'
import {
  canRequestLAN, interfaceRoleRequest, lanConfirmationCandidate, lanRequestProblem, primaryIngress, requestedLANs, requestedWANs,
  revokeLANConfirmation, sameInterfaceRoles, setInterfaceRole, setPrimaryInterface, stageLANConfirmation, storedLANConfirmation,
  validInterfaceName, validWANName, type InterfaceRoleRequest,
} from '../interfaceRoles'
import type { Config, RouterInterface } from '../types'

const props = defineProps<{
  draft: Config['lan']
  applied?: Config['lan']
  interfaces?: RouterInterface[]
  failed: boolean
  applying: boolean
}>()
const emit = defineEmits<{ refresh: [] }>()
const { t } = useI18n()
const roles = ['auto', 'lan', 'wan'] as const
const enteredName = ref('')
const enteredRole = ref<'lan' | 'wan' | 'primary'>('wan')
const inventory = computed(() => new Map(props.interfaces?.map(device => [device.name, device])))
const primary = computed(() => primaryIngress(props.draft))
const savedLANs = computed(() => props.applied ? requestedLANs(props.applied) : [])
const savedWANs = computed(() => requestedWANs(props.applied))
const names = computed(() => Array.from(new Set([
  ...requestedLANs(props.draft), ...requestedWANs(props.draft), ...savedLANs.value, ...savedWANs.value,
  ...inventory.value.keys(),
])).filter(name => name !== 'lo' || name === primary.value || savedWANs.value.includes(name) || requestedWANs(props.draft).includes(name)))
const changed = computed(() => !!props.applied && !sameInterfaceRoles(props.applied, props.draft))
const loading = computed(() => !props.failed && props.interfaces === undefined)
const review = ref<{ name: string; candidate: string }>()
const riskAccepted = ref(false)
const reviewCurrent = computed(() => !!review.value && candidateFor(review.value.name) === review.value.candidate)
const legacyPrimaryNeedsReview = computed(() => {
  const { applied, draft } = props
  if (!applied || applied.strict_ingress || applied.additional_interfaces?.length || applied.additional_wans?.length ||
      Object.keys(applied.confirmed_lans ?? {}).length ||
      primaryIngress(applied) !== primary.value || inventory.value.get(primary.value)?.ingress !== 'active') return false
  const candidate = candidateFor(primary.value)
  return !!candidate && candidate !== storedLANConfirmation(draft, primary.value)
})
const endingLegacyIngress = computed(() => legacyPrimaryNeedsReview.value &&
  !!(props.draft.additional_interfaces?.length || props.draft.additional_wans?.length))
const typedName = computed(() => enteredName.value.trim())
const formProblem = computed(() => {
  const name = typedName.value
  if (!name) return
  if (enteredRole.value === 'wan' ? !validWANName(name) : name === 'lo' || !validInterfaceName(name)) {
    return enteredRole.value === 'wan' ? 'invalidWANName' : 'invalidName'
  }
  if (name === primary.value) return 'alreadyPrimary'
  if (enteredRole.value === 'wan') return
  const problem = lanRequestProblem(inventory.value.get(name))
  if (problem === 'wan' || savedWANs.value.includes(name) || requestedWANs(props.draft).includes(name)) return 'wanConflict'
  if (enteredRole.value === 'lan' && primary.value === 'lo') return 'replaceLoopback'
  if (problem === 'unverified') return 'unverified'
  return problem
})

const reasonKeys: Record<string, string> = {
  'interface is missing': 'missing',
  'configured WAN interface': 'configuredWAN',
  'loopback interface': 'loopback',
  'carries the default route': 'defaultRoute',
  'carries a default route': 'defaultRoute',
  'no IPv4 address': 'noIPv4',
  'Keenetic WAN role': 'keeneticWAN',
  'Keenetic policy egress': 'keeneticPolicy',
  'conflicting Keenetic interface identity': 'keeneticIdentity',
  'interface discovery reports uplink evidence': 'discoveryUplink',
  'Interception is installed on this interface.': 'installed',
  'Interface is missing; installed ingress state is unknown.': 'missingUnknown',
  'Installed ingress state is unknown.': 'unknownInstall',
  'Not configured for interception.': 'unselected',
  'Interface is missing and is not configured for interception.': 'missingUnselected',
}

function translateReason(reason: string): string {
  if (Object.hasOwn(reasonKeys, reason)) return t(`interfaceRoles.reason.${reasonKeys[reason]}`)
  const stale = '; LAN confirmation no longer matches this topology'
  if (reason.endsWith(stale)) {
    return t('interfaceRoles.reason.confirmationMismatch', { reason: translateReason(reason.slice(0, -stale.length)) })
  }
  const retained = 'retained Keenetic protection (not freshly confirmed): '
  if (reason.startsWith(retained)) {
    return t('interfaceRoles.reason.keeneticRetained', { reason: translateReason(reason.slice(retained.length)) })
  }
  if (reason.startsWith('IPv4 address unavailable: ')) return t('interfaceRoles.reason.addressUnavailable')
  if (reason.startsWith('read IPv6 default routes: ')) return t('interfaceRoles.reason.ipv6RoutesUnavailable')
  const defaultTable = /^ambiguous (?:IPv[46] )?default route in table (\d+)$/.exec(reason)
  if (defaultTable) return t('interfaceRoles.reason.ambiguousRoute', { table: defaultTable[1] })
  const incompleteTable = /^incomplete (?:IPv[46] )?default route egress in table (\d+)$/.exec(reason)
  if (incompleteTable) return t('interfaceRoles.reason.incompleteEgress', { table: incompleteTable[1] })
  const missingTable = /^(?:IPv[46] )?default route egress is missing from link snapshot \(table (\d+)\)$/.exec(reason)
  if (missingTable) return t('interfaceRoles.reason.missingEgress', { table: missingTable[1] })
  const ambiguousIdentity = /^ambiguous configured WAN identity (".*")$/.exec(reason)
  if (ambiguousIdentity) return t('interfaceRoles.reason.ambiguousIdentity', { name: ambiguousIdentity[1] })
  const alternateName = /^matches configured WAN alternative name (".*")$/.exec(reason)
  if (alternateName) return t('interfaceRoles.reason.alternateName', { name: alternateName[1] })
  const family = /^shares a master or port with (".*?"): (.+)$/.exec(reason)
  if (family) return t('interfaceRoles.reason.sharedLink', { name: family[1], reason: translateReason(family[2]!) })
  return reason
}

function ingressReason(name: string) {
  const { ingress_reason: detail, discovery_warning: warning } = inventory.value.get(name) ?? {}
  return {
    detail: detail ? translateReason(detail) : '',
    warning: warning ? translateReason(warning) : '',
  }
}

function rowNotice(name: string) {
  const device = inventory.value.get(name)
  const role = interfaceRoleRequest(props.draft, name)
  if (role === 'lan' && (lanRequestProblem(device) === 'wan' || requestedWANs(props.draft).includes(name))) {
    return candidateFor(name) ? 'confirmationConflict' : 'wanConflict'
  }
  if (device?.missing) return 'missing'
  if (!device && props.interfaces !== undefined) return 'notListed'
  if (role === 'lan' && !device && props.failed) return 'unavailable'
  if (device?.ingress === 'unselected' && role !== 'wan' && lanRequestProblem(device) === 'pending') return 'pendingSubnet'
  if (role === 'lan' && !savedLANs.value.includes(name) && lanRequestProblem(device) === 'unverified') return 'unverified'
  if (ingressReason(name).warning) return undefined
  if (device?.role === 'wan') return 'wanHint'
  return undefined
}

function candidateFor(name: string) {
  return lanConfirmationCandidate(props.draft, name, inventory.value.get(name))
}

function confirmationNote(name: string) {
  if (inventory.value.get(name)?.lan_confirmation_unavailable) return 'unverified'
  const draft = storedLANConfirmation(props.draft, name)
  const saved = storedLANConfirmation(props.applied, name)
  if (!draft) return saved ? 'removed' : undefined
  if (!props.interfaces) return 'unverified'
  if (draft !== candidateFor(name)) return 'stale'
  return draft === saved ? 'saved' : 'staged'
}

function reviewConfirmation(name: string) {
  const candidate = candidateFor(name)
  if (!candidate || props.applying) return
  riskAccepted.value = false
  review.value = { name, candidate }
}

function acceptConfirmation() {
  if (!review.value || !riskAccepted.value || props.applying) return
  const { name, candidate } = review.value
  if (stageLANConfirmation(props.draft, name, candidate, inventory.value.get(name))) review.value = undefined
}

function roleDisabled(name: string, role: InterfaceRoleRequest) {
  if (role === 'lan') {
    return primary.value === 'lo' || !canRequestLAN(inventory.value.get(name)) ||
      savedWANs.value.includes(name) || requestedWANs(props.draft).includes(name)
  }
  return role === 'wan' && !validWANName(name)
}

function changeRole(name: string, event: Event) {
  const select = event.target as HTMLSelectElement
  const role = roles.find(option => option === select.value)
  if (!role || props.applying || roleDisabled(name, role) ||
      !setInterfaceRole(props.draft, name, role, inventory.value.get(name))) {
    select.value = interfaceRoleRequest(props.draft, name)
  }
}

function stageName() {
  if (props.applying || loading.value || !typedName.value || (formProblem.value && formProblem.value !== 'pending')) return
  const name = typedName.value
  const device = inventory.value.get(name)
  const staged = enteredRole.value === 'primary'
    ? setPrimaryInterface(props.draft, name, device, true)
    : setInterfaceRole(props.draft, name, enteredRole.value, device, true)
  if (staged) enteredName.value = ''
}
</script>

<template>
  <NCard size="small">
    <template #header>
      <span class="interface-heading"><Network :size="16" aria-hidden="true" /> {{ t('settings.routerNet') }}</span>
    </template>
    <div class="interface-settings">
      <p>{{ t('interfaceRoles.autoHint') }}</p>
      <section aria-labelledby="applied-ingress-heading">
        <div class="interface-heading applied-heading">
          <h3 id="applied-ingress-heading">{{ t('interfaceRoles.applied') }}</h3>
          <NButton size="small" :loading="loading" @click="emit('refresh')">{{ t('interfaceRoles.refresh') }}</NButton>
        </div>
        <p v-if="failed" class="interface-warning" role="status">{{ t('interfaceRoles.inventoryFailed') }}</p>
        <ul class="interface-list">
          <li v-for="name in savedLANs" :key="name" class="interface-row">
            <div class="interface-identity">
              <span>{{ inventory.get(name)?.label || name }}</span>
              <small v-if="inventory.get(name)?.label && inventory.get(name)?.label !== name" class="mono muted">{{ name }}</small>
            </div>
            <div class="ingress-report">
              <span :class="inventory.get(name)?.ingress === 'skipped' ? 'interface-warning' : 'muted'">
                {{ t(`interfaceRoles.ingress.${inventory.get(name)?.ingress ?? 'unknown'}`) }}
              </span>
              <small v-if="ingressReason(name).detail" class="muted">{{ ingressReason(name).detail }}</small>
              <small v-if="ingressReason(name).warning" class="interface-warning">
                {{ t('interfaceRoles.discoveryWarning', { reason: ingressReason(name).warning }) }}
              </small>
            </div>
          </li>
        </ul>
        <p v-if="savedWANs.length" class="manual-wans">
          {{ t('interfaceRoles.savedWANs') }}
          <span v-for="name in savedWANs" :key="name" class="wan-name mono">{{ name }}</span>
        </p>
      </section>

      <NAlert v-if="changed" type="info" role="status">{{ t('interfaceRoles.pendingApply') }}</NAlert>
      <NAlert v-if="endingLegacyIngress" type="warning" role="status">
        {{ t('interfaceRoles.confirmation.primarySkip', { name: primary }) }}
      </NAlert>
      <details class="interface-expert">
        <summary>{{ t('interfaceRoles.expert') }}</summary>
        <div class="expert-content">
          <p>{{ t('interfaceRoles.expertHint') }}</p>
          <ul class="interface-list">
            <li v-for="name in names" :key="name" class="interface-row">
              <div class="interface-identity">
                <span>{{ inventory.get(name)?.label || name }}</span>
                <small v-if="inventory.get(name)?.label && inventory.get(name)?.label !== name" class="mono muted">{{ name }}</small>
                <small v-if="rowNotice(name)" :class="['wanConflict', 'confirmationConflict'].includes(rowNotice(name) ?? '') ? 'interface-warning' : 'muted'">
                  {{ t(`interfaceRoles.${rowNotice(name)}`) }}
                </small>
                <small v-if="ingressReason(name).warning" class="interface-warning">{{ ingressReason(name).warning }}</small>
              </div>
              <span v-if="name === primary" class="primary-role">{{ t('interfaceRoles.primary') }}</span>
              <select v-else :aria-label="t('interfaceRoles.requestedFor', { name })" class="role-control"
                :value="interfaceRoleRequest(draft, name)" :disabled="applying || loading" @change="changeRole(name, $event)">
                <option v-for="role in roles" :key="role" :value="role"
                  :disabled="interfaceRoleRequest(draft, name) !== role && roleDisabled(name, role)">
                  {{ t(`interfaceRoles.role.${role}`) }}
                </option>
              </select>
              <div v-if="candidateFor(name) || confirmationNote(name)" class="confirmation-row">
                <small v-if="name === primary && legacyPrimaryNeedsReview && !endingLegacyIngress" class="interface-warning">
                  {{ t('interfaceRoles.confirmation.primarySkip', { name }) }}
                </small>
                <small v-if="confirmationNote(name)" :class="confirmationNote(name) === 'stale' ? 'interface-warning' : 'muted'">
                  {{ t(`interfaceRoles.confirmation.${confirmationNote(name)}`) }}
                </small>
                <NButton v-if="candidateFor(name) && candidateFor(name) !== storedLANConfirmation(draft, name)" size="small"
                  :disabled="applying" :aria-label="t('interfaceRoles.confirmation.reviewFor', { name })"
                  @click="reviewConfirmation(name)">
                  {{ t(storedLANConfirmation(draft, name) ? 'interfaceRoles.confirmation.reviewAgain' : 'interfaceRoles.confirmation.review') }}
                </NButton>
                <NButton v-if="storedLANConfirmation(draft, name)" size="small" :disabled="applying"
                  :aria-label="t('interfaceRoles.confirmation.removeFor', { name })"
                  @click="revokeLANConfirmation(draft, name)">
                  {{ t('interfaceRoles.confirmation.remove') }}
                </NButton>
              </div>
            </li>
          </ul>
          <form class="named-interface" @submit.prevent="stageName">
            <div class="named-field">
              <label for="interface-request-name">{{ t('interfaceRoles.name') }}</label>
              <NInput v-model:value="enteredName" class="mono"
                :input-props="{ id: 'interface-request-name', spellcheck: false, 'aria-describedby': 'interface-name-note' }" />
            </div>
            <label class="named-field">
              {{ t('interfaceRoles.requestedRole') }}
              <select v-model="enteredRole" class="role-control">
                <option value="wan">{{ t('interfaceRoles.role.wan') }}</option>
                <option value="lan">{{ t('interfaceRoles.role.lan') }}</option>
                <option value="primary">{{ t('interfaceRoles.primary') }}</option>
              </select>
            </label>
            <NButton attr-type="submit" :disabled="applying || loading || !typedName || (!!formProblem && formProblem !== 'pending')">{{ t('interfaceRoles.stage') }}</NButton>
            <p id="interface-name-note" class="interface-name-note muted" aria-live="polite">
              {{ t(formProblem ? `interfaceRoles.${formProblem}` : enteredRole === 'wan' ? 'interfaceRoles.wanNameHint' : 'interfaceRoles.nameHint') }}
            </p>
          </form>
          <p v-if="draft.additional_interfaces?.length" class="muted">
            {{ t('interfaceRoles.vpnHint') }} {{ t('settings.additionalLANDNSHint') }}
          </p>
        </div>
      </details>
    </div>
    <NModal :show="!!review" preset="card" :title="t('interfaceRoles.confirmation.title', { name: review?.name ?? '' })"
      :aria-label="t('interfaceRoles.confirmation.title', { name: review?.name ?? '' })"
      style="width: min(520px, 94vw)" @update:show="shown => { if (!shown) review = undefined }">
      <div class="confirmation-dialog">
        <NAlert type="warning">{{ t('interfaceRoles.confirmation.risk') }}</NAlert>
        <p v-if="review && ingressReason(review.name).warning" class="interface-warning">
          {{ t('interfaceRoles.discoveryWarning', { reason: ingressReason(review.name).warning }) }}
        </p>
        <p>{{ t('interfaceRoles.confirmation.scope') }}</p>
        <NAlert v-if="!reviewCurrent" type="warning" role="status">{{ t('interfaceRoles.confirmation.reviewChanged') }}</NAlert>
        <NCheckbox v-model:checked="riskAccepted" :disabled="!reviewCurrent || applying">{{ t('interfaceRoles.confirmation.acknowledge') }}</NCheckbox>
      </div>
      <template #footer>
        <div class="confirmation-actions">
          <NButton @click="review = undefined">{{ t('common.cancel') }}</NButton>
          <NButton type="warning" :disabled="applying || !reviewCurrent || !riskAccepted" @click="acceptConfirmation">
            {{ t('interfaceRoles.confirmation.stage') }}
          </NButton>
        </div>
      </template>
    </NModal>
  </NCard>
</template>

<style scoped>
.interface-settings, .expert-content { display: grid; gap: 12px; }
.interface-settings p, .interface-settings h3 { margin: 0; }
.interface-heading { display: flex; align-items: center; gap: 8px; }
.applied-heading { justify-content: space-between; margin-bottom: 4px; }
.applied-heading h3 { font-size: 0.95rem; }
.interface-list { padding: 0; margin: 0; list-style: none; }
.interface-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(7.5rem, auto);
  gap: 6px 12px;
  align-items: center;
  padding: 8px 0;
  border-bottom: 1px solid var(--line);
}
.interface-identity, .ingress-report { display: grid; overflow-wrap: anywhere; }
.ingress-report { text-align: end; max-width: 24ch; justify-self: end; }
.manual-wans { display: flex; flex-wrap: wrap; gap: 4px 8px; padding-top: 8px; }
.wan-name { border-radius: 4px; padding: 0 6px; background: var(--page); overflow-wrap: anywhere; min-width: 0; }
.interface-warning { color: var(--warn); }
.interface-expert { border-top: 1px solid var(--line); }
.interface-expert summary { cursor: pointer; font-weight: 600; padding-block: 10px; }
.interface-expert summary:focus-visible, .role-control:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.primary-role { text-align: end; }
.named-interface { display: flex; flex-wrap: wrap; align-items: flex-end; gap: 8px; }
.named-field { display: grid; gap: 4px; }
.named-field:first-child { flex: 1 1 10rem; min-width: 0; }
.interface-name-note { flex-basis: 100%; }
.role-control {
  font: inherit;
  color: var(--text);
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 4px;
  min-height: 36px;
  padding: 4px 8px;
}
.role-control:disabled { opacity: 0.6; }
.confirmation-row, .confirmation-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.confirmation-row { grid-column: 1 / -1; }
.confirmation-actions { justify-content: flex-end; }
.confirmation-dialog { display: grid; gap: 12px; }
.confirmation-dialog p { margin: 0; }
@media (pointer: coarse) { .role-control { min-height: 44px; } }
@media (max-width: 420px) {
  .interface-row { grid-template-columns: minmax(0, 1fr) minmax(6rem, auto); }
  .ingress-report { max-width: 16ch; }
}
</style>
