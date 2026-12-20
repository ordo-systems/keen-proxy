<script setup lang="ts">
import { computed } from 'vue'
import { NButton, NInput, NSelect } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import type { ManualFields } from '../../domain/connectionDraft'
import { protocolHasTLS, wizardAdvancedFields, type FormField } from './wizardSchema'

// Protocol-specific form fields and collapsible advanced options for Step 1.
const props = defineProps<{
  protocol: string
  method: string
  fields: ManualFields
  inputFields: FormField[]
  fieldError: string
  advanced: boolean
}>()

const emit = defineEmits<{
  'update:field': [key: string, value: string]
  'update:advanced': [value: boolean]
}>()

const { t } = useI18n()

const VLESS_SECURITY_OPTIONS = [
  { value: 'reality', label: 'REALITY' },
  { value: 'tls', label: 'TLS' },
  { value: 'none', label: 'None' },
]

const SHADOWSOCKS_CIPHER_OPTIONS = [
  'aes-128-gcm',
  'aes-256-gcm',
  'chacha20-ietf-poly1305',
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
].map((value) => ({ value, label: value }))

const SOCKS_VERSION_OPTIONS = ['5', '4', '4a'].map((value) => ({ value, label: value }))

const hasTLS = computed(() => protocolHasTLS(props.protocol, props.method))
const advancedFields = computed(() => wizardAdvancedFields(props.protocol))

function setField(key: string, value: string) {
  emit('update:field', key, value)
}
</script>

<template>
  <div class="form-grid">
    <label v-for="f in inputFields" :key="f.key" class="field">
      <span>{{ f.label }}</span>
      <NInput
        :value="fields[f.key]"
        :type="f.secret ? 'password' : 'text'"
        :show-password-on="f.secret ? 'click' : undefined"
        :status="fieldError === f.key ? 'error' : undefined"
        :input-props="{ autocomplete: 'off', spellcheck: false }"
        @update:value="(v: string) => setField(f.key, v)"
      />
    </label>
    <label v-if="method === 'manual' && protocol === 'vless'" class="field">
      <span>{{ t('ui.security') }}</span>
      <NSelect
        :value="fields.security"
        :options="VLESS_SECURITY_OPTIONS"
        @update:value="(v: string) => setField('security', v)"
      />
    </label>
    <label
      v-if="hasTLS && (protocol !== 'vless' || fields.security !== 'none')"
      class="field"
    >
      <span>SNI</span>
      <NInput
        :value="fields.sni"
        @update:value="(v: string) => setField('sni', v)"
      />
    </label>
    <template v-if="method === 'manual' && protocol === 'vless' && fields.security === 'reality'">
      <label class="field">
        <span>{{ t('ui.publicKey') }}</span>
        <NInput
          :value="fields.publicKey"
          :status="fieldError === 'publicKey' ? 'error' : undefined"
          @update:value="(v: string) => setField('publicKey', v)"
        />
      </label>
      <label class="field">
        <span>Short ID</span>
        <NInput
          :value="fields.shortId"
          @update:value="(v: string) => setField('shortId', v)"
        />
      </label>
    </template>
    <label v-if="method === 'manual' && protocol === 'shadowsocks'" class="field">
      <span>{{ t('ui.cipher') }}</span>
      <NSelect
        :value="fields.cipher"
        :options="SHADOWSOCKS_CIPHER_OPTIONS"
        @update:value="(v: string) => setField('cipher', v)"
      />
    </label>
    <label v-if="method === 'manual' && protocol === 'socks'" class="field">
      <span>SOCKS</span>
      <NSelect
        :value="fields.version"
        :options="SOCKS_VERSION_OPTIONS"
        @update:value="(v: string) => setField('version', v)"
      />
    </label>
  </div>
  <template v-if="advancedFields.length && method === 'manual'">
    <NButton text @click="emit('update:advanced', !advanced)">
      {{ t('ui.advanced') }}
    </NButton>
    <div v-if="advanced" class="form-grid">
      <label v-for="f in advancedFields" :key="f.key" class="field">
        <span>{{ f.label }}</span>
        <NInput
          :value="fields[f.key]"
          :type="f.secret ? 'password' : 'text'"
          show-password-on="click"
          @update:value="(v: string) => setField(f.key, v)"
        />
      </label>
    </div>
  </template>
  <p v-if="protocol === 'socks'" class="muted">{{ t('ui.socksNote') }}</p>
</template>

<style scoped>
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
.form-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: 0 24px;
  margin-top: 20px;
}
@media (max-width: 720px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
}
</style>
