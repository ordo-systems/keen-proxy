import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useMessage } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { api } from '../../api'
import { store } from '../../composables/store'
import { discoveredLANs } from '../../domain/lanDiscovery'
import type { DirectSourceAddress, NdmsPolicyStatus, RouterInterface } from '../../types'

// Manages async router inventory, NDMS policy catalog, device list, and direct
// source addresses for the Clients view, refreshing after Apply.
export function useClientResources() {
  const message = useMessage()
  const { t } = useI18n()

  const openSources = ref<string>()
  const sourceAddresses = ref<DirectSourceAddress[]>()
  const sourcesLoading = ref(false)
  const sourcesFailed = ref(false)

  async function loadDirectSources() {
    if (sourcesLoading.value) return
    sourcesLoading.value = true
    sourcesFailed.value = false
    try {
      sourceAddresses.value = await api.directSources()
    } catch {
      sourceAddresses.value = undefined
      sourcesFailed.value = true
    } finally {
      sourcesLoading.value = false
    }
  }

  function toggleDirectSources(key: string) {
    openSources.value = openSources.value === key ? undefined : key
    if (openSources.value && !sourceAddresses.value) void loadDirectSources()
  }

  const inventory = ref<RouterInterface[]>([])
  const inventoryLoading = ref(false)
  const inventoryFailed = ref(false)
  const discoveredSubnets = computed(() => discoveredLANs(inventory.value))
  const inventoryReady = computed(() => !inventoryLoading.value && discoveredSubnets.value.length > 0)
  const manualOverride = ref(false)
  const canEditManually = computed(() => inventoryReady.value || manualOverride.value)

  async function loadInventory() {
    if (inventoryLoading.value) return
    inventoryLoading.value = true
    inventoryFailed.value = false
    manualOverride.value = false
    try {
      inventory.value = await store.readInterfaceInventory()
    } catch {
      inventory.value = []
      inventoryFailed.value = true
    } finally {
      inventoryLoading.value = false
    }
  }

  // The catalog and the accepted device modes can both change on a watchdog tick.
  const ndms = ref<NdmsPolicyStatus>()
  const ndmsLoading = ref(false)
  let ndmsRequest = 0

  async function loadNdmsAndDevices() {
    const request = ++ndmsRequest
    ndmsLoading.value = true
    const [catalog, devices] = await Promise.allSettled([api.ndmsPolicy(), store.refreshDevices()])
    if (request !== ndmsRequest) return
    ndms.value = catalog.status === 'fulfilled'
      ? catalog.value
      : { state: 'unavailable', policies: [], reason: 'read' }
    ndmsLoading.value = false
    if (devices.status === 'rejected') message.warning(t('clients.refreshDevicesFailed'))
  }

  onBeforeUnmount(() => {
    ndmsRequest++
  })

  // Refresh after Apply while this view is mounted; entering it also reads changes
  // applied elsewhere.
  watch(() => store.state.saved, (next, previous) => {
    // Logout clears the snapshot; it must not start new authenticated reads.
    if (!next || next === previous) return
    void loadNdmsAndDevices()
    if (openSources.value) void loadDirectSources()
  })

  function refresh() {
    void loadInventory()
    if (openSources.value) void loadDirectSources()
    return loadNdmsAndDevices()
  }

  return {
    openSources,
    sourceAddresses,
    sourcesLoading,
    sourcesFailed,
    loadDirectSources,
    toggleDirectSources,
    inventory,
    inventoryLoading,
    inventoryFailed,
    discoveredSubnets,
    inventoryReady,
    manualOverride,
    canEditManually,
    ndms,
    ndmsLoading,
    loadNdmsAndDevices,
    refresh,
  }
}
