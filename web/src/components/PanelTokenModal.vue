<script setup lang="ts">
import { ref, watch } from 'vue'
import { NAlert, NButton, NInput, NModal } from 'naive-ui'
import { useI18n } from 'vue-i18n'

const props = defineProps<{
  show: boolean
  busy?: boolean
  error?: string
  title: string
  hint: string
  submitLabel: string
}>()
const emit = defineEmits<{
  submit: [token: string]
  cancel: []
}>()
const { t } = useI18n()
const token = ref('')

watch(() => props.show, (open) => {
  if (!open) token.value = ''
})

function submit() {
  const credential = token.value.trim()
  if (!credential || props.busy) return
  token.value = ''
  emit('submit', credential)
}

function cancel() {
  if (props.busy) return
  token.value = ''
  emit('cancel')
}
</script>

<template>
  <NModal
    :show="show"
    preset="card"
    :title="title"
    :aria-label="title"
    :mask-closable="!busy"
    :close-on-esc="!busy"
    :closable="!busy"
    style="width: min(420px, 94vw)"
    @update:show="value => { if (!value) cancel() }"
  >
    <form class="token-form" @submit.prevent="submit">
      <p class="token-hint">{{ hint }}</p>
      <NInput
        v-model:value="token"
        type="password"
        :placeholder="t('login.token')"
        :input-props="{ 'aria-label': t('login.token'), autocomplete: 'off' }"
        :disabled="busy"
        autofocus
      />
      <NAlert v-if="error" type="error" role="alert">{{ error }}</NAlert>
      <NButton type="primary" attr-type="submit" :loading="busy" :disabled="!token.trim()">{{ submitLabel }}</NButton>
    </form>
  </NModal>
</template>

<style scoped>
.token-form {
  display: grid;
  gap: 12px;
}
.token-hint {
  margin: 0;
  color: var(--muted);
}
</style>
