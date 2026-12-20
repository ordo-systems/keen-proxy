import type { Connection, Subscription, SubscriptionMode } from '../types'

type Selection = Pick<Subscription, 'mode' | 'selected' | 'manual_backups' | 'selection_required'>

export function setMode(selection: Selection, mode: SubscriptionMode, members: Connection[]) {
  if (selection.mode === mode) return
  selection.mode = mode
  if (mode === 'manual') {
    if (!selection.selected || !members.some(c => c.id === selection.selected && !c.disabled)) {
      selection.selected = members.find(c => !c.disabled)?.id
    }
    if (!selection.selected && members.length > 0) selection.selection_required = true
  } else {
    delete selection.selected
    delete selection.manual_backups
    delete selection.selection_required
  }
}

export function selectMember(selection: Selection, id: string) {
  removeBackup(selection, id)
  selection.selected = id
  delete selection.selection_required
}

export function addBackup(selection: Selection, id: string) {
  selection.manual_backups = [...(selection.manual_backups ?? []), id]
}

export function removeBackup(selection: Selection, id: string) {
  const rest = selection.manual_backups?.filter(member => member !== id)
  selection.manual_backups = rest?.length ? rest : undefined
}

export function moveBackup(selection: Selection, rank: number, step: number) {
  // The UI ranks backups starting at one; arrays start at zero.
  const list = selection.manual_backups!
  const [id] = list.splice(rank - 1, 1)
  list.splice(rank - 1 + step, 0, id!)
}
