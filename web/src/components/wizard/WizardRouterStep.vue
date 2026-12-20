<script setup lang="ts">
import { NButton, NCheckbox, NInput } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import type { RouterInterface } from '../../types'
import RouterInterfaceSelect from '../RouterInterfaceSelect.vue'

// Step 1 (router-interface mode): binds an existing router VPN interface by name and device.
defineProps<{
  protocolName: string
  name: string
  routerDevice: string | null
  showAll: boolean
  canUseRouterDevice: boolean
  busy: boolean
}>()

const emit = defineEmits<{
  'update:name': [value: string]
  'update:routerDevice': [value: string | null]
  'update:showAll': [checked: boolean]
  inventory: [devices: RouterInterface[] | null]
  choose: [device: RouterInterface]
  back: []
  validate: []
}>()

const { t } = useI18n()
</script>

<template>
  <div class="split-view">
    <section>
      <h2>{{ protocolName }}</h2>
      <div class="router-fields">
        <label class="field">
          <span>{{ t('dialog.name') }}</span>
          <NInput
            :value="name"
            size="large"
            :disabled="busy"
            @update:value="(v: string) => emit('update:name', v)"
          />
        </label>
        <NCheckbox
          :checked="showAll"
          :disabled="busy"
          @update:checked="(checked: boolean) => emit('update:showAll', checked)"
        >{{ t('ui.routerAdvancedMode') }}</NCheckbox>
        <p v-if="showAll" class="muted">{{ t('ui.routerAdvancedHint') }}</p>
        <RouterInterfaceSelect
          :value="routerDevice"
          :show-all="showAll"
          :disabled="busy"
          @update:value="(v: string | null) => emit('update:routerDevice', v)"
          @inventory="(devices: RouterInterface[] | null) => emit('inventory', devices)"
          @choose="(device: RouterInterface) => emit('choose', device)"
        />
      </div>
    </section>
    <aside class="detail-pane">
      <h2>{{ t('ui.routerHowItWorks') }}</h2>
      <p>{{ t('ui.routerSetup') }}<br />{{ t('ui.routerAssignedTraffic') }}</p>
      <div class="router-check-note">
        <strong>{{ t('ui.connectivityLater') }}</strong>
        <p class="muted">{{ t('ui.routerCheckOnly') }}</p>
      </div>
    </aside>
    <div class="wizard-actions router-actions">
      <NButton :disabled="busy" @click="emit('back')">{{ t('ui.back') }}</NButton>
      <NButton
        type="primary"
        :loading="busy"
        :disabled="busy || !canUseRouterDevice || !name.trim()"
        @click="emit('validate')"
      >{{ t('ui.formatCheck') }}</NButton>
    </div>
  </div>
</template>

<style scoped>
h2 {
  font-size: 24px;
  margin: 0 0 16px;
}
.field {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-bottom: 16px;
  min-width: 0;
}
.field > span {
  color: var(--muted);
}
.router-fields {
  max-width: 620px;
}
.router-fields .field {
  margin-bottom: 24px;
}
.router-fields .field > span {
  font-weight: 600;
  color: var(--text);
}
.router-check-note {
  margin-top: 24px;
  padding: 16px;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: var(--card);
}
.router-check-note p {
  margin: 6px 0 0;
}
.wizard-actions {
  grid-column: 1/-1;
  display: flex;
  justify-content: space-between;
  padding-top: 20px;
  border-top: 1px solid var(--line);
  gap: 16px;
}
.router-actions {
  grid-column: 1;
  border-top: 0;
  padding-top: 0;
  justify-content: flex-start;
}
@media (max-width: 720px) {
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
