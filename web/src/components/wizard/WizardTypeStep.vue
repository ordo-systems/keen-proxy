<script setup lang="ts">
import { computed } from 'vue'
import { NButton } from 'naive-ui'
import { LockKeyhole, Network, Router, Server, Shield } from '@lucide/vue'
import { useI18n } from 'vue-i18n'
import type { WizardMethodOption } from './wizardSchema'

// Step 0: lets the user choose the connection protocol and import/input method.
const props = defineProps<{
  protocol: string
  method: string
  protocolName: string
  isRouterInterface: boolean
  methods: WizardMethodOption[]
}>()

const emit = defineEmits<{
  'select-protocol': [value: string]
  'update:method': [value: string]
  next: []
}>()

const { t } = useI18n()

const protocols = computed(() => [
  { id: 'wireguard', name: 'WireGuard', hint: '.conf', icon: Network },
  { id: 'amneziawg', name: 'AmneziaWG', hint: '.conf / vpn://', icon: Network },
  { id: 'vless', name: 'VLESS', hint: 'TLS / REALITY', icon: Shield },
  { id: 'shadowsocks', name: 'Shadowsocks', hint: 'AEAD', icon: LockKeyhole },
  { id: 'trojan', name: 'Trojan', hint: 'TLS', icon: LockKeyhole },
  { id: 'hysteria2', name: 'Hysteria2', hint: 'QUIC', icon: Network },
  { id: 'socks', name: 'SOCKS', hint: '5 / 4a', icon: Server },
  { id: 'router-interface', name: t('ui.routerVPN'), hint: t('ui.routerTileHint'), icon: Router },
])

const selectedMethod = computed({
  get: () => props.method,
  set: (value: string) => emit('update:method', value),
})
</script>

<template>
  <div class="split-view">
    <section>
      <h2>{{ t('ui.typeMethod') }}</h2>
      <div class="protocols">
        <button
          v-for="p in protocols"
          :key="p.id"
          :class="{ selected: protocol === p.id }"
          :aria-pressed="protocol === p.id"
          @click="emit('select-protocol', p.id)"
        >
          <component :is="p.icon" :size="28" aria-hidden="true" />
          <span>
            <b>{{ p.name }}</b>
            <small>{{ p.hint }}</small>
          </span>
        </button>
      </div>
      <NButton text style="margin-top: 24px" @click="emit('select-protocol', 'raw')">
        {{ t('ui.moreProtocols') }}
      </NButton>
    </section>
    <aside class="detail-pane">
      <h2>{{ isRouterInterface ? protocolName : `${t('ui.method')} ${protocolName}` }}</h2>
      <p v-if="isRouterInterface">
        {{ t('ui.routerUseExisting') }}<br /><span class="muted">{{ t('ui.routerSelectNext') }}</span>
      </p>
      <label v-for="m in methods" :key="m.value" class="method">
        <input
          v-model="selectedMethod"
          type="radio"
          :value="m.value"
          name="connection-method"
        />{{ m.label }}
      </label>
      <NButton type="primary" size="large" @click="emit('next')">
        {{ t('ui.next') }}
      </NButton>
      <p class="muted">{{ t('ui.afterApply') }}</p>
    </aside>
  </div>
</template>

<style scoped>
h2 {
  font-size: 24px;
  margin: 0 0 16px;
}
.protocols {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}
.protocols button {
  display: flex;
  align-items: center;
  gap: 22px;
  padding: 24px;
  min-height: 112px;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: transparent;
  color: var(--text);
  text-align: left;
  cursor: pointer;
}
.protocols button.selected {
  border: 2px solid var(--accent);
  background: color-mix(in srgb, var(--accent) 9%, transparent);
}
.protocols button > span {
  min-width: 0;
  overflow-wrap: anywhere;
}
.protocols button > svg {
  flex: none;
}
.protocols b {
  font-size: 22px;
}
.protocols small {
  display: block;
  color: var(--muted);
  margin-top: 6px;
}
.method {
  display: flex;
  gap: 16px;
  padding: 18px 0;
  border-bottom: 1px solid var(--line);
  margin-bottom: 12px;
  cursor: pointer;
}
.method input {
  accent-color: var(--accent);
  width: 20px;
  height: 20px;
}
.detail-pane > .n-button {
  margin-top: 28px;
}
@media (max-width: 720px) {
  .protocols {
    gap: 10px;
  }
  .protocols button {
    padding: 16px 12px;
    gap: 12px;
    min-height: 105px;
    flex-wrap: wrap;
  }
  .protocols b {
    font-size: 18px;
  }
}
</style>
