import { computed, onUnmounted, ref, shallowRef } from 'vue'
import { useI18n } from 'vue-i18n'
import { panelTokenRefusal, store } from '../../composables/store'
import { GeoSiteRequestStale } from '../../domain/nativeRuleSets'

export type GeoSiteCatalog = { url: string; tags: string[] }

type GeoSiteAction = {
  current: () => boolean
  run: (current: () => boolean, token?: string) => Promise<void>
}

// Coordinate stale-safe GeoSite router requests and panel-token retry state inside a modal.
export function useGeoSiteAction() {
  const { t } = useI18n()
  const error = ref('')
  const busy = ref(false)
  const token = ref('')
  const retry = shallowRef<GeoSiteAction>()
  const locked = computed(() => busy.value || !!retry.value || store.groupRenameLocked.value)

  let context = 0
  onUnmounted(() => { context++ })

  function cancelRetry() {
    retry.value = undefined
    token.value = ''
    error.value = ''
  }

  function invalidate() {
    context++
    if (retry.value && !retry.value.current()) {
      cancelRetry()
      error.value = t('geoSite.stale')
    } else if (!busy.value) {
      error.value = ''
    }
  }

  function start(current: () => boolean, run: GeoSiteAction['run']) {
    const requestContext = context
    return execute({
      current: () => requestContext === context && !store.groupRenameLocked.value && current(),
      run,
    })
  }

  async function execute(action: GeoSiteAction, authToken?: string) {
    if (busy.value) return
    if (!action.current()) {
      cancelRetry()
      error.value = t('geoSite.stale')
      return
    }
    error.value = ''
    busy.value = true
    token.value = ''
    try {
      await action.run(action.current, authToken)
      retry.value = undefined
    } catch (err) {
      if (err instanceof GeoSiteRequestStale || !action.current()) {
        retry.value = undefined
        error.value = t('geoSite.stale')
      } else if (panelTokenRefusal(err)) {
        retry.value = action
        if (authToken) error.value = t('nativeSRS.tokenRejected')
      } else {
        retry.value = undefined
        const detail = (err as Error).message
        error.value = authToken ? detail.replaceAll(authToken, '[redacted]') : detail
      }
    } finally {
      busy.value = false
    }
  }

  function authorize() {
    const trimmed = token.value.trim()
    if (retry.value && trimmed) return execute(retry.value, trimmed)
  }

  return { error, busy, token, retry, locked, cancelRetry, invalidate, start, authorize }
}
