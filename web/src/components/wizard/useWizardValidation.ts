import { ref, watch, type ComputedRef, type Ref } from 'vue'
import { useMessage } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { api } from '../../api'
import { store } from '../../composables/store'
import type { Config, Connection } from '../../types'
import {
  classifyConnectionImport,
  connectionErrorKey,
  createTokenValidationGate,
  DRAFT_CHANGED,
  importConnections,
  manualConnection,
  selectAmneziaProfile,
  STALE_IMPORT,
  suggestedConnectionName,
  type ManualFields,
} from '../../domain/connectionDraft'
import { boundRouterInterface, routerInterfaceID } from '../../domain/routerInterface'
import { validateConnectionIdentity } from './wizardSchema'

export interface WizardValidationOptions {
  step: Ref<number>
  protocol: Ref<string>
  method: Ref<string>
  busy: Ref<boolean>
  error: Ref<string>
  fieldError: Ref<string>
  fields: ManualFields
  link: Ref<string>
  fileText: Ref<string>
  candidates: Ref<Connection[]>
  chosen: Ref<number | null>
  validated: Ref<Connection | null>
  saved: Ref<boolean>
  routerDevice: Ref<string | null>
  isRouterInterface: ComputedRef<boolean>
  canUseRouterDevice: ComputedRef<boolean>
  getSeq: () => number
  nextSeq: () => number
  isAlive: () => boolean
  applyImportedName: (name: string) => void
  onSaved: (id: string) => void
}

// Coordinates candidate decoding, pinned-snapshot server validation, one-shot token retry, and draft commit.
export function useWizardValidation(opts: WizardValidationOptions) {
  const { t } = useI18n()
  const message = useMessage()
  const tokenGate = createTokenValidationGate<{ kind: 'validate' | 'save'; connection: Connection }>()
  const tokenPromptOpen = ref(false)
  const tokenError = ref('')

  function cancelTokenPrompt() {
    tokenGate.cancel()
    tokenPromptOpen.value = false
    tokenError.value = ''
  }

  watch(opts.step, () => {
    cancelTokenPrompt()
  })

  function report(cause: unknown, fallback = 'ui.invalid') {
    const key = cause instanceof Error ? cause.message : ''
    opts.fieldError.value = key
    opts.error.value = key === 'duplicate' ? t('ui.duplicate') : t(connectionErrorKey(cause, fallback))
  }

  // Decode previews only; credentials enter the shared draft after explicit review.
  async function pastedAmnezia(): Promise<Connection> {
    const uri = opts.fields.amneziawg!.trim()
    const classified = classifyConnectionImport(uri, 'profile.vpn', opts.protocol.value)
    if (classified.kind !== 'vpn') throw new Error('amnezia_invalid_profile')
    const seq = opts.nextSeq()
    const { profiles } = await api.importAmnezia(classified.uri)
    if (!opts.isAlive() || seq !== opts.getSeq() || opts.fields.amneziawg!.trim() !== uri) {
      throw new Error(STALE_IMPORT)
    }
    if (!profiles.length) throw new Error('amnezia_unsupported_profile')
    opts.candidates.value = profiles
    const selected = selectAmneziaProfile(profiles, opts.chosen.value)
    opts.applyImportedName(suggestedConnectionName(profiles, opts.chosen.value))
    return selected
  }

  // Decode and build the candidate connection before pinning the draft snapshot
  // for server validation (so async decoders like pastedAmnezia can advance fileSequence).
  async function prepareCandidate(): Promise<Connection> {
    let candidate: Connection
    if (opts.isRouterInterface.value) {
      if (!opts.canUseRouterDevice.value) throw new Error('routerDevice')
      const device = opts.routerDevice.value ?? ''
      const id = routerInterfaceID(opts.fields.name ?? '', device, store.state.config?.connections ?? [])
      candidate = manualConnection({ ...opts.fields, id, routerDevice: device })
    } else if (
      opts.method.value === 'manual' &&
      opts.protocol.value === 'amneziawg' &&
      opts.fields.amneziawg?.trim().startsWith('vpn://')
    ) {
      candidate = await pastedAmnezia()
    } else if (opts.method.value === 'manual') {
      candidate = manualConnection(opts.fields)
    } else if (opts.method.value === 'link') {
      await api.parseLink(opts.link.value.trim())
      candidate = importConnections(opts.link.value, 'profile.txt')[0]!
    } else if (opts.method.value === 'conf') {
      candidate = importConnections(opts.fileText.value, 'profile.conf')[0]!
    } else if (opts.method.value === 'json') {
      const parsed = importConnections(opts.fileText.value, 'profile.json')
      if (parsed.length !== 1) throw new Error('file')
      candidate = parsed[0]!
    } else {
      candidate = selectAmneziaProfile(opts.candidates.value, opts.chosen.value)
    }
    if (!opts.isRouterInterface.value) {
      candidate = {
        ...candidate,
        id: opts.fields.id!.trim(),
        name: opts.fields.name!.trim() || opts.fields.id!.trim(),
      }
    }
    validateConnectionIdentity(candidate, store.state.config?.connections ?? [])
    return candidate
  }

  // Validate the prepared candidate against its pinned draft snapshot without saving or starting the engine.
  async function validatePrepared(
    candidate: Connection,
    pinnedConfig: Config,
    pinnedSnapshot: string,
    pinnedSeq: number,
    oneShotToken?: string,
  ): Promise<Connection> {
    if (!opts.isAlive()) throw new Error(STALE_IMPORT)
    if (
      pinnedSeq !== opts.getSeq() ||
      store.state.config !== pinnedConfig ||
      JSON.stringify(pinnedConfig) !== pinnedSnapshot
    ) {
      throw new Error(DRAFT_CHANGED)
    }
    await store.validateDraftEdit(
      { ...pinnedConfig, connections: [...(pinnedConfig.connections ?? []), candidate] },
      oneShotToken,
    )
    if (!opts.isAlive()) throw new Error(STALE_IMPORT)
    if (
      pinnedSeq !== opts.getSeq() ||
      store.state.config !== pinnedConfig ||
      JSON.stringify(pinnedConfig) !== pinnedSnapshot
    ) {
      throw new Error(DRAFT_CHANGED)
    }
    if (
      opts.isRouterInterface.value &&
      (!opts.canUseRouterDevice.value || opts.routerDevice.value !== boundRouterInterface(candidate))
    ) {
      throw new Error(DRAFT_CHANGED)
    }
    return candidate
  }

  function finishAction(outcome: { kind: 'validate' | 'save'; connection: Connection }) {
    if (outcome.kind === 'validate') {
      opts.validated.value = outcome.connection
      opts.step.value = 2
      return
    }
    store.state.config!.connections!.push(outcome.connection)
    opts.saved.value = true
    message.info(t('ui.afterApply'))
    opts.onSaved(outcome.connection.id)
  }

  function handleActionError(cause: unknown) {
    if (!opts.isAlive() || (cause as Error).message === STALE_IMPORT) return
    if ((cause as Error).message === DRAFT_CHANGED) {
      opts.validated.value = null
      opts.step.value = 1
      opts.error.value = t('ui.configChanged')
      return
    }
    report(cause)
  }

  async function runAction(kind: 'validate' | 'save') {
    opts.busy.value = true
    opts.error.value = ''
    opts.fieldError.value = ''
    try {
      const candidate = await prepareCandidate()
      if (!opts.isAlive()) return
      const pinnedConfig = store.state.config
      if (!pinnedConfig) throw new Error(DRAFT_CHANGED)
      const pinnedSnapshot = JSON.stringify(pinnedConfig)
      const pinnedSeq = opts.getSeq()
      const result = await tokenGate.run(async (oneShotToken) => ({
        kind,
        connection: await validatePrepared(candidate, pinnedConfig, pinnedSnapshot, pinnedSeq, oneShotToken),
      }))
      if (!opts.isAlive() || result.status === 'stale') return
      if (result.status === 'token_required') {
        tokenError.value = ''
        tokenPromptOpen.value = true
        return
      }
      finishAction(result.value)
    } catch (cause) {
      handleActionError(cause)
    } finally {
      opts.busy.value = false
    }
  }

  async function retryWithToken(credential: string) {
    if (opts.busy.value) return
    opts.busy.value = true
    tokenError.value = ''
    try {
      const result = await tokenGate.retry(credential)
      if (!opts.isAlive()) return
      if (result.status === 'token_required') {
        tokenError.value = t('dialog.tokenRejected')
        return
      }
      tokenPromptOpen.value = false
      if (result.status === 'ok') finishAction(result.value)
    } catch (cause) {
      tokenPromptOpen.value = false
      handleActionError(cause)
    } finally {
      opts.busy.value = false
    }
  }

  async function validate() {
    if (opts.busy.value) return
    await runAction('validate')
  }

  // Revalidate against the current draft before adding the profile; Apply remains separate.
  async function save() {
    if (opts.busy.value || opts.saved.value) return
    if (!opts.validated.value) {
      opts.error.value = t('ui.configChanged')
      opts.step.value = 1
      return
    }
    await runAction('save')
  }

  return {
    tokenPromptOpen,
    tokenError,
    cancelTokenPrompt,
    retryWithToken,
    validate,
    save,
  }
}
