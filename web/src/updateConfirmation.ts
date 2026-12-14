import type { UpdateSelection, UpdateStatus } from './types'
import { updatePanelMode } from './updatePanel.ts'

// The daemon's eligibility flag covers the platform and the installed build variant.
export function canMigrateToPackage(status: UpdateStatus | undefined, selection: UpdateSelection) {
  return !!status && updatePanelMode(status) === 'installer' && !status.demo && !selection.rollback &&
    !!status.checked_at && !status.check_failed && status.latest === selection.target &&
    status.package_migration_available === true
}

// Each dialog owns its consent; closing it without confirming discards the choice.
export function prepareReleaseConfirmation<T>(
  status: UpdateStatus | undefined,
  release: { target: string; rollback: boolean },
  install: (selection: UpdateSelection) => T,
) {
  const migrationAvailable = canMigrateToPackage(status, release)
  let migrate = false
  const selection = { rollback: release.rollback, target: release.target }
  return {
    migrationAvailable,
    setMigration(checked: boolean) {
      migrate = migrationAvailable && checked
    },
    confirm() {
      return install(migrate ? { ...selection, migrate_to_package: true } : selection)
    },
  }
}
