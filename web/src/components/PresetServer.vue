<script setup lang="ts">
import { computed } from 'vue'
import { NSelect } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { store } from '../store'
import { appliedPinBlocked, pinnedMember } from '../groups'
import type { Group } from '../types'

const props = defineProps<{ group: Group }>()
const { t } = useI18n()
const feed = computed(() => store.state.config?.subscriptions?.find(s => s.id === props.group.target))
const unavailable = computed(() => props.group.subscription_member && !pinnedMember(store.state.config, props.group))
const blocked = computed(() => appliedPinBlocked(store.applied.value, props.group))
const options = computed(() => {
  const choices = [{ value: '', label: t('subs.wholeFeed') }]
  if (unavailable.value && props.group.subscription_member) {
    choices.push({ value: props.group.subscription_member, label: t('subs.pinUnavailable') })
  }
  if (!feed.value?.disabled) {
    for (const c of store.state.config?.connections ?? []) {
      if (c.subscription === props.group.target && !c.disabled) {
        choices.push({ value: c.id, label: c.name ? `${c.name} · ${c.id}` : c.id })
      }
    }
  }
  return choices
})

function select(id: string) {
  if (id) props.group.subscription_member = id
  else delete props.group.subscription_member
}
</script>

<template>
  <div v-if="feed || blocked">
    <NSelect v-if="feed" filterable size="small" :disabled="store.state.applying" :aria-label="t('subs.mode')"
      :value="group.subscription_member ?? ''" :options="options" @update:value="select" />
    <small v-if="blocked" role="alert">{{ t('subs.pinBlocked') }}</small>
    <small v-else-if="unavailable && !group.disabled" role="alert">{{ t('subs.pinWarning') }}</small>
  </div>
</template>
