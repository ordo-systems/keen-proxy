<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { NAlert, NButton, NInput, NModal } from 'naive-ui'
import { api } from '../../api'
import { store } from '../../composables/store'
import {
  geoSiteCatalogInUse,
  setGeoSiteCatalogURL,
  validGeoSiteCatalogURL,
  withCurrentGeoSiteRequest,
} from '../../domain/nativeRuleSets'
import { useGeoSiteAction, type GeoSiteCatalog } from './useGeoSiteAction'

const props = defineProps<{
  available: boolean
  catalog?: GeoSiteCatalog
}>()

const emit = defineEmits<{
  'update:catalog': [catalog: GeoSiteCatalog]
}>()

const { t } = useI18n()
const geoSite = useGeoSiteAction()

const show = ref(false)
const stale = ref(false)
const sourceInput = ref('')
const previewed = ref(false)

const geoSiteDraft = computed(() => store.state.config)
const geoSiteURL = computed(() => geoSiteDraft.value?.geosite_url ?? '')
const pendingURL = computed(() => sourceInput.value.trim())
const sourceInUse = computed(() => !!geoSiteDraft.value && geoSiteCatalogInUse(geoSiteDraft.value))
const sourceEditable = computed(() => !stale.value && !sourceInUse.value && !store.groupRenameLocked.value)
const sourceReady = computed(() =>
  sourceEditable.value && !geoSite.locked.value && previewed.value &&
  props.catalog?.url === pendingURL.value && pendingURL.value !== geoSiteURL.value,
)

watch([geoSiteDraft, geoSiteURL, pendingURL], ([draft, url], [previousDraft, previousURL]) => {
  previewed.value = false
  if (draft !== previousDraft || url !== previousURL) {
    if (show.value) stale.value = true
  }
  geoSite.invalidate()
}, { flush: 'sync' })

watch(show, (open) => {
  if (!open) geoSite.cancelRetry()
})

function open() {
  if (!geoSiteDraft.value || !props.available || geoSite.locked.value) return
  stale.value = false
  sourceInput.value = geoSiteURL.value
  previewed.value = false
  geoSite.error.value = ''
  show.value = true
}

function previewSource() {
  const url = pendingURL.value
  const current = () => show.value && sourceEditable.value && pendingURL.value === url
  if (!url || geoSite.locked.value || !current()) return
  if (!validGeoSiteCatalogURL(url)) {
    geoSite.error.value = t('nativeSRS.invalidURL')
    return
  }
  return geoSite.start(current, (matches, token) =>
    withCurrentGeoSiteRequest(matches, () => api.geoSiteTags(url, token), ({ tags }) => {
      emit('update:catalog', { url, tags })
      previewed.value = true
    }),
  )
}

function saveSource(remove = false) {
  const draft = geoSiteDraft.value
  if (!draft || geoSite.locked.value || !sourceEditable.value || (!remove && !sourceReady.value)) return
  const cached = props.catalog
  const url = remove ? '' : pendingURL.value
  if (!setGeoSiteCatalogURL(draft, url)) return
  if (cached?.url === url) emit('update:catalog', cached)
  show.value = false
}

function submit() {
  if (geoSite.retry.value) return geoSite.authorize()
  return sourceReady.value ? saveSource() : previewSource()
}

defineExpose({ open, busy: geoSite.busy, locked: geoSite.locked })
</script>

<template>
  <NModal v-model:show="show" preset="card" class="group-editor"
    :mask-closable="!geoSite.busy.value" :close-on-esc="!geoSite.busy.value" :closable="!geoSite.busy.value"
    :title="t('geoSite.source')" :aria-label="t('geoSite.source')">
    <form class="group-editor-form" @submit.prevent="submit">
      <p>{{ t('geoSite.sourceIntro') }}</p>
      <div>
        <label for="geosite-source-url">{{ t('geoSite.url') }}</label>
        <NInput v-model:value="sourceInput" :input-props="{ id: 'geosite-source-url', spellcheck: false, autocomplete: 'off' }"
          :disabled="!sourceEditable || !!geoSite.retry.value" />
      </div>
      <NAlert v-if="sourceInUse" type="info" role="status">{{ t('geoSite.sourceInUse') }}</NAlert>
      <NAlert v-if="previewed && catalog?.url === pendingURL" type="success" role="status">
        {{ t('geoSite.previewReady', { count: catalog.tags.length }) }}
      </NAlert>
      <NAlert v-if="stale || geoSite.error.value" type="warning" role="alert">
        {{ stale ? t('geoSite.stale') : geoSite.error.value }}
      </NAlert>
      <template v-if="geoSite.retry.value">
        <label>{{ t('login.token') }}
          <NInput v-model:value="geoSite.token.value" type="password" :input-props="{ autocomplete: 'off' }" :disabled="geoSite.busy.value" />
        </label>
        <div class="group-editor-actions">
          <NButton :disabled="geoSite.busy.value" @click="geoSite.cancelRetry">{{ t('common.cancel') }}</NButton>
          <NButton type="primary" attr-type="submit" :disabled="!geoSite.token.value.trim() || geoSite.busy.value" :loading="geoSite.busy.value">
            {{ t('nativeSRS.continueWithToken') }}
          </NButton>
        </div>
      </template>
      <div v-else class="group-editor-actions">
        <NButton v-if="geoSiteURL" type="error" quaternary :disabled="!sourceEditable || geoSite.locked.value"
          @click="saveSource(true)">{{ t('geoSite.removeSource') }}</NButton>
        <NButton :disabled="geoSite.busy.value" @click="show = false">{{ t('common.cancel') }}</NButton>
        <NButton :disabled="!pendingURL || !sourceEditable || geoSite.locked.value" :loading="geoSite.busy.value"
          @click="previewSource">{{ t('geoSite.previewSource') }}</NButton>
        <NButton type="primary" attr-type="submit" :disabled="!sourceReady">{{ t('ui.saveDraft') }}</NButton>
      </div>
    </form>
  </NModal>
</template>

<style scoped>
:global(.n-modal.group-editor) { width: min(520px, calc(100vw - 24px)); }
.group-editor-form { display: grid; gap: 16px; }
.group-editor-form label { display: block; margin-bottom: 4px; }
.group-editor-form p { margin: 4px 0 0; }
.group-editor-actions { display: flex; justify-content: flex-end; flex-wrap: wrap; gap: 8px; }
</style>
