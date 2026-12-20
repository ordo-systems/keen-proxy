<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { store } from '../composables/store'
import { routerTimestamp } from '../composables/useRouterTimestamp'
import { hasProbeTime, useHealthState } from '../composables/health'
const props = defineProps<{ id: string; compact?: boolean }>()
const { t, locale } = useI18n()
// Display HTTP probe freshness; a running process alone does not imply connectivity.
const appliedOff = computed(() => !!store.applied.value?.connections?.find((connection) => connection.id === props.id)?.disabled)
const health = computed(() => appliedOff.value ? undefined : store.state.status?.health?.[props.id])
const unknown = computed(() => !!health.value?.unknown)
const tone = useHealthState(() => health.value, () => store.state.config?.failover?.interval)
const label = computed(() => {
  if (appliedOff.value) return t('conn.probesOff')
  if (unknown.value) return t('conn.probeInconclusive')
  if (tone.value === 'up') return t('conn.probeLatency', { ms: health.value!.latency_ms })
  return t(`conn.probe${tone.value === 'down' ? 'Down' : tone.value === 'stale' ? 'Stale' : 'Unknown'}`)
})
const checked = computed(() => {
  const h = health.value
  if (!h) return ''
  const raw = h.unknown ? h.probe_checked : h.checked
  return hasProbeTime(raw) ? routerTimestamp(raw!, 'time', locale.value) : ''
})
const lastConfirmed = computed(() => {
  const h = health.value
  if (!h?.unknown || !hasProbeTime(h.checked)) return ''
  const time = routerTimestamp(h.checked, 'time', locale.value)
  return h.ok ? t('conn.probeLastOk', { ms: h.latency_ms, time }) : t('conn.probeLastDown', { time })
})
const diagnostic = computed(() => health.value?.unknown ? (health.value.probe_error ?? '') : (health.value?.error ?? ''))
const title = computed(() => appliedOff.value ? t('conn.probesOff') : [t('conn.probeHint'), label.value, checked.value ? t('conn.probeChecked', { time: checked.value }) : '', lastConfirmed.value, diagnostic.value].filter(Boolean).join(' · '))
</script>
<template>
  <span :class="['connection-health', appliedOff ? 'off' : tone, { compact }]" :title="title" :aria-label="title">
    <span class="probe-dot" aria-hidden="true" />
    <span>{{ label }}</span>
    <template v-if="!compact && !appliedOff">
      <small v-if="checked">{{ t('conn.probeChecked', { time: checked }) }}</small>
      <small v-else>{{ t('conn.probeHint') }}</small>
      <small v-if="lastConfirmed">{{ lastConfirmed }}</small>
      <small v-if="diagnostic" class="probe-error">{{ diagnostic }}</small>
    </template>
  </span>
</template>
<style scoped>
.connection-health { display:flex; align-items:center; gap:7px; flex-wrap:wrap; color:var(--muted); font-size:12px; }
.connection-health:not(.compact) { padding:10px 0; }
.compact { display:inline-flex; flex-wrap:nowrap; font-size:11px; }
.probe-dot { width:7px; height:7px; border-radius:50%; background:currentColor; flex:none; }
.up { color:var(--ok); }
.down { color:var(--bad); }
.off { color:var(--muted); }
small { color:var(--muted); font-size:11px; }
.probe-error { width:100%; color:var(--bad); overflow-wrap:anywhere; }
</style>
