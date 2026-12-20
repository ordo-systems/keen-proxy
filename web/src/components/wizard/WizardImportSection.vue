<script setup lang="ts">
import { computed, ref } from 'vue'
import { NButton, NInput, NSelect } from 'naive-ui'
import { Upload } from '@lucide/vue'
import { useI18n } from 'vue-i18n'
import type { Connection } from '../../types'
import { protocolOf, serverOf } from '../../utils/conn'

// Import input controls for Step 1: file dropzone, profile selector, link, JSON, and conf/AWG paste.
const props = defineProps<{
  protocol: string
  method: string
  filename: string
  link: string
  fileText: string
  amneziawg: string
  candidates: Connection[]
  chosen: number | null
}>()

const emit = defineEmits<{
  file: [file: File | undefined]
  'update:link': [value: string]
  'update:fileText': [value: string]
  'update:amneziawg': [value: string]
  'update:chosen': [value: number | null]
}>()

const { t } = useI18n()
const fileInput = ref<HTMLInputElement | null>(null)

const profileOptions = computed(() =>
  props.candidates.map((c, i) => ({
    label: `${c.name || protocolOf(c)} · ${serverOf(c).host || i + 1}`,
    value: i,
  })),
)

function drop(event: DragEvent) {
  event.preventDefault()
  emit('file', event.dataTransfer?.files[0])
}

function resetFileInput() {
  if (fileInput.value) fileInput.value.value = ''
}

defineExpose({ resetFileInput })
</script>

<template>
  <div
    v-if="method === 'file'"
    class="dropzone"
    @dragover.prevent
    @drop="drop"
  >
    <Upload :size="32" />
    <b>{{ filename || t('ui.selectFile') }}</b>
    <p>{{ t('ui.fileHint') }}</p>
    <NButton @click="fileInput?.click()">
      {{ filename ? t('ui.replaceFile') : t('ui.byFile') }}
    </NButton>
    <input
      ref="fileInput"
      type="file"
      accept=".conf,.txt,.json,.vpn"
      hidden
      @change="emit('file', ($event.target as HTMLInputElement).files?.[0])"
    />
  </div>
  <NSelect
    v-if="candidates.length > 1 && (method === 'file' || (method === 'manual' && protocol === 'amneziawg'))"
    :value="chosen"
    :options="profileOptions"
    :placeholder="t('ui.pickProfile')"
    :aria-label="t('ui.pickProfile')"
    style="margin: 16px 0"
    @update:value="(v: number | null) => emit('update:chosen', v)"
  />
  <label v-if="method === 'link'" class="field">
    <span>{{ t('ui.byLink') }}</span>
    <NInput
      :value="link"
      type="password"
      show-password-on="click"
      :input-props="{ autocomplete: 'off', spellcheck: false }"
      placeholder="vless://…"
      @update:value="(v: string) => emit('update:link', v)"
    />
  </label>
  <label v-if="method === 'json'" class="field">
    <span>sing-box JSON</span>
    <NInput
      :value="fileText"
      type="textarea"
      :autosize="{ minRows: 6, maxRows: 12 }"
      :input-props="{ autocomplete: 'off', spellcheck: false }"
      @update:value="(v: string) => emit('update:fileText', v)"
    />
  </label>
  <label v-if="method === 'conf' || (method === 'manual' && protocol === 'amneziawg')" class="field">
    <span>{{ protocol === 'amneziawg' ? t('ui.awgImport') : t('ui.pasteConf') }}</span>
    <NInput
      v-if="protocol === 'amneziawg'"
      :value="amneziawg"
      type="textarea"
      :autosize="{ minRows: 10, maxRows: 18 }"
      :input-props="{ autocomplete: 'off', spellcheck: false }"
      @update:value="(v: string) => emit('update:amneziawg', v)"
    />
    <NInput
      v-else
      :value="fileText"
      type="textarea"
      :autosize="{ minRows: 10, maxRows: 18 }"
      :input-props="{ autocomplete: 'off', spellcheck: false }"
      @update:value="(v: string) => emit('update:fileText', v)"
    />
  </label>
  <p v-if="protocol === 'amneziawg'" class="muted">{{ t('ui.awgHint') }}</p>
  <p v-if="protocol === 'wireguard' || protocol === 'amneziawg'" class="muted">{{ t('ui.confPolicy') }}</p>
  <p v-if="protocol === 'wireguard' && method === 'conf'" class="muted">{{ t('ui.wgPortPolicy') }}</p>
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
.dropzone {
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  gap: 12px;
  border: 1px dashed var(--line);
  border-radius: 8px;
  padding: 28px 20px;
}
.dropzone p {
  margin: 0;
  color: var(--muted);
}
.dropzone b {
  overflow-wrap: anywhere;
  max-width: 100%;
}
</style>
