import { ref, shallowRef, watch } from 'vue'
import type { FeatureStatus, RouterInterface } from './types.ts'

export type OpenWrtScopeCapability = 'checking' | 'available' | 'unsupported' | 'failed' | 'demo'

export function useOpenWrtScopeDiscovery(networkVisible: () => boolean, api: {
  interfaces(): Promise<RouterInterface[]>
  features(scope: true): Promise<FeatureStatus>
}) {
  const interfaces = shallowRef<RouterInterface[]>()
  const capability = ref<OpenWrtScopeCapability>('checking')
  const attempt = ref(0)

  watch([networkVisible, attempt], ([visible], _, onCleanup) => {
    if (!visible) return
    let current = true
    onCleanup(() => { current = false })
    interfaces.value = undefined
    capability.value = 'checking'
    // Suggestions are optional. A failed inventory is not an empty inventory.
    void api.interfaces().then((rows) => { if (current) interfaces.value = rows }, () => {})
    void api.features(true).then((result) => {
      if (!current) return
      if (!result) capability.value = 'failed'
      else if (result.demo) capability.value = 'demo'
      else if (result.openwrt_scope_available === true) capability.value = 'available'
      else capability.value = result.openwrt_scope_probe_failed === true ? 'failed' : 'unsupported'
    }, () => { if (current) capability.value = 'failed' })
  }, { immediate: true, flush: 'sync' })

  return {
    interfaces, capability,
    retry() { if (networkVisible() && capability.value === 'failed') attempt.value++ },
  }
}
