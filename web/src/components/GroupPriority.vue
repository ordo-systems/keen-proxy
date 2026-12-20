<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { NButton, NModal } from 'naive-ui'
import { ArrowDown, ArrowUp, GripVertical, ListOrdered } from '@lucide/vue'
import { groupKey, groupPriority, isUdpPortGroup, moveGroup } from '../domain/groups'
import { targetLabel } from '../composables/store'
import type { Group } from '../types'

const props = defineProps<{ groups: Group[] }>()
const { t } = useI18n()
const show = ref(false)
const dragged = ref<Group>()
const over = ref<Group>()
const announcement = ref('')
const lanes = computed(() => {
  const items: Group[][] = [[], [], [], []]
  for (const group of props.groups) items[groupPriority(group)]!.push(group)
  return items
})

function move(group: Group, to: Group | undefined, index: number, total: number) {
  if (to && moveGroup(props.groups, group, to)) {
    announcement.value = t('groups.priorityMoved', { name: group.name, position: index + 1, total })
  }
}

async function moveByButton(event: MouseEvent, group: Group, to: Group | undefined, index: number, total: number) {
  const button = event.currentTarget
  move(group, to, index, total)
  // Moving a keyed row can detach its focused button during Vue's DOM update.
  if (button instanceof HTMLButtonElement && button === document.activeElement) {
    await nextTick()
    if (button.isConnected) button.focus()
  }
}

function startDrag(event: DragEvent, group: Group) {
  if (!event.dataTransfer) return
  event.dataTransfer.effectAllowed = 'move'
  event.dataTransfer.setData('text/plain', groupKey(group))
  dragged.value = group
}

function dragOver(event: DragEvent, group: Group) {
  const source = dragged.value
  if (!source || source === group || groupPriority(source) !== groupPriority(group)) {
    over.value = undefined
    return
  }
  event.preventDefault()
  if (event.dataTransfer) event.dataTransfer.dropEffect = 'move'
  over.value = group
}

function endDrag() {
  dragged.value = undefined
  over.value = undefined
}

function drop(event: DragEvent, group: Group, index: number, total: number) {
  if (dragged.value && over.value === group) {
    event.preventDefault()
    move(dragged.value, group, index, total)
  }
  endDrag()
}

watch(show, () => {
  announcement.value = ''
  endDrag()
})
</script>

<template>
  <NButton @click="show = true">
    <template #icon><ListOrdered :size="16" /></template>
    {{ t('groups.priority') }}
  </NButton>
  <NModal v-model:show="show" preset="card" class="priority-dialog" :title="t('groups.priority')" :aria-label="t('groups.priority')">
    <p class="muted priority-intro">{{ t('groups.priorityIntro') }}</p>
    <p role="status" class="priority-announcement">{{ announcement }}</p>
    <div v-if="groups.length" class="priority-lanes">
      <section v-for="(items, lane) in lanes" :key="lane" v-show="items.length">
        <h3>{{ t(['groups.priorityBlockEntries', 'groups.priorityBlockGeo', 'groups.priorityRouteEntries', 'groups.priorityRouteGeo'][lane]!) }}</h3>
        <ol class="priority-list" role="list">
          <li v-for="(group, i) in items" :key="groupKey(group)" class="priority-row"
            :class="{ 'priority-over': over === group }"
            @dragover="dragOver($event, group)" @dragleave.self="over = undefined" @drop="drop($event, group, i, items.length)">
            <span v-if="items.length > 1" class="priority-grip" draggable="true" aria-hidden="true"
              @dragstart="startDrag($event, group)" @dragend="endDrag"><GripVertical :size="16" /></span>
            <span class="priority-rank" aria-hidden="true">{{ i + 1 }}</span>
            <span class="priority-label">
              <strong>{{ group.name }}</strong>
              <small class="muted">{{ targetLabel(group.target) }}<template v-if="isUdpPortGroup(group)"> · {{ t('groups.udpPorts') }}</template><template v-if="group.disabled"> · {{ t('groups.groupOff') }}</template></small>
            </span>
            <span class="priority-buttons">
              <NButton quaternary size="small" :aria-disabled="i === 0" :title="t('groups.priorityUp', { name: group.name })"
                :aria-label="t('groups.priorityUp', { name: group.name })" @click="moveByButton($event, group, items[i - 1], i - 1, items.length)"><ArrowUp :size="16" /></NButton>
              <NButton quaternary size="small" :aria-disabled="i === items.length - 1" :title="t('groups.priorityDown', { name: group.name })"
                :aria-label="t('groups.priorityDown', { name: group.name })" @click="moveByButton($event, group, items[i + 1], i + 1, items.length)"><ArrowDown :size="16" /></NButton>
            </span>
          </li>
        </ol>
      </section>
    </div>
    <p v-else class="muted">{{ t('groups.priorityEmpty') }}</p>
    <p class="muted priority-dns">{{ t('groups.priorityDNS') }}</p>
  </NModal>
</template>

<style scoped>
:global(.n-modal.priority-dialog) { width: min(620px, calc(100vw - 24px)); }
.priority-intro { margin: 0 0 16px; }
.priority-lanes { display: grid; gap: 16px; max-height: 52dvh; overflow-y: auto; }
h3 { margin: 0 0 4px; font-size: 14px; }
.priority-list { list-style: none; padding: 0; margin: 0; }
.priority-row { display: flex; align-items: center; gap: 8px; min-height: 46px; padding: 4px; border-top: 1px solid var(--line); }
.priority-over { outline: 1px solid currentColor; outline-offset: -1px; }
.priority-grip { display: flex; align-items: center; cursor: grab; }
.priority-rank { min-width: 2ch; text-align: center; font-variant-numeric: tabular-nums; }
.priority-label { flex: 1; min-width: 0; overflow-wrap: anywhere; }
.priority-label small { display: block; }
.priority-buttons { display: flex; flex: none; }
.priority-buttons :deep(button) { min-width: 44px; min-height: 44px; }
.priority-buttons :deep([aria-disabled='true']) { opacity: .45; cursor: default; }
.priority-announcement { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
.priority-dns { margin: 16px 0 0; font-size: 13px; }
@media (pointer: coarse) { .priority-grip { display: none; } }
</style>
