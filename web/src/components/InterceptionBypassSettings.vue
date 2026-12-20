<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { NButton, NCard, NCheckbox, NDynamicInput, NFormItem, NInput, NSelect } from 'naive-ui'
import { primaryIngress } from '../domain/openwrtScope'
import type { Config } from '../types'

const props = defineProps<{ config: Config }>()
const { t } = useI18n()
const interfaces = computed(() => {
  const lan = props.config.lan
  return [primaryIngress(lan), ...(lan.additional_interfaces ?? [])].map(value => ({ value, label: value }))
})
const protocols = [{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }]

function add() {
  const rules = props.config.interception_bypass ??= []
  rules.push({ name: '', enabled: true, sources: [''], destinations: [''], protocols: ['tcp', 'udp'] })
}

function remove(index: number) {
  const rules = props.config.interception_bypass
  rules?.splice(index, 1)
  if (!rules?.length) delete props.config.interception_bypass
}
</script>

<template>
  <NCard size="small" :title="t('bypass.title')">
    <p class="muted">{{ t('bypass.hint') }}</p>
    <fieldset v-for="(rule, index) in config.interception_bypass" :key="index">
      <legend>{{ rule.name || t('bypass.name') }}</legend>
      <NFormItem :label="t('bypass.name')"><NInput v-model:value="rule.name" /></NFormItem>
      <NFormItem :label="t('bypass.sources')">
        <NDynamicInput v-model:value="rule.sources" placeholder="192.168.7.10" :min="1" />
      </NFormItem>
      <NFormItem :label="t('bypass.destinations')">
        <NDynamicInput v-model:value="rule.destinations" placeholder="203.0.113.8/32" :min="1" />
      </NFormItem>
      <NFormItem :label="t('bypass.protocols')">
        <NSelect v-model:value="rule.protocols" multiple :options="protocols" />
      </NFormItem>
      <NFormItem :label="t('bypass.ingress')">
        <NSelect :value="rule.interface ?? null" clearable :placeholder="t('bypass.any')" :options="interfaces"
          @update:value="value => rule.interface = value ?? undefined" />
      </NFormItem>
      <div class="row">
        <NCheckbox v-model:checked="rule.enabled">{{ t('features.enabled') }}</NCheckbox>
        <NButton size="small" @click="remove(index)">{{ t('common.delete') }}</NButton>
      </div>
    </fieldset>
    <NButton size="small" @click="add">{{ t('bypass.add') }}</NButton>
  </NCard>
</template>

<style scoped>
fieldset { min-width: 0; margin: 0 0 1rem; border: 1px solid currentColor; border-radius: 6px; }
legend { overflow-wrap: anywhere; max-width: 100%; }
</style>
