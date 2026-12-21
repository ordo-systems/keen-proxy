import type { EntwarePackageDiagnostics, UpdatePreferences, UpdateSelection, UpdateStatus } from '../types'
import { updatePanelMode, updatesAvailable } from './updatePanel.ts'

export type MigrationPrereqIssue =
  | 'loading'
  | 'probe-failed'
  | 'missing-packages'
  | 'opkg-unavailable'
  | 'config-issues'
  | null

// Evaluate whether Entware prerequisites currently block switching a raw install to a package.
export function migrationPrereqIssue(
  prereqs: EntwarePackageDiagnostics | undefined,
  loading: boolean,
  probeFailed: boolean,
): MigrationPrereqIssue {
  if (prereqs && !prereqs.applicable) return null
  if (loading) return 'loading'
  if (probeFailed) return 'probe-failed'
  if (!prereqs || prereqs.ready) return null
  if (!prereqs.opkg_available) return 'opkg-unavailable'
  if (prereqs.config_unreadable || prereqs.config_issues.length > 0) return 'config-issues'
  if (prereqs.packages.some((p) => !p.installed)) return 'missing-packages'
  return null
}

// Historical raw installations have no saved value. Explicit raw installs return false.
export function migrationPreferred(prefs: UpdatePreferences) {
  return prefs.migrate_to_package !== false
}

// Older daemons omit this capability flag and keep the existing behavior.
export function migrationUnsupported(status: UpdateStatus | undefined) {
  return status?.package_migration_unsupported === true
}

export interface MigrationChoice {
  // The value last reviewed by the user, or the value this action successfully saved.
  expected: boolean
  selected: boolean
}

// Save against the latest saved schedule. A stale choice must be reviewed again.
export async function saveMigrationChoice(
  choice: MigrationChoice,
  status: UpdateStatus,
  save: (prefs: UpdatePreferences) => Promise<UpdateStatus>,
): Promise<boolean> {
  if (updatePanelMode(status) !== 'installer' || migrationUnsupported(status) ||
      status.job?.state === 'running' || migrationPreferred(status.prefs) !== choice.expected) return false
  if (choice.selected === choice.expected) return true

  const next = await save({ ...status.prefs, migrate_to_package: choice.selected })
  if (updatePanelMode(next) !== 'installer' || migrationPreferred(next.prefs) !== choice.selected) return false
  choice.expected = choice.selected
  return true
}

// Do not install if the persistent choice became stale or failed to save.
export async function installWithMigrationPreference(
  selection: UpdateSelection,
  choice: MigrationChoice | undefined,
  status: UpdateStatus,
  save: (prefs: UpdatePreferences) => Promise<UpdateStatus>,
  install: (selection: UpdateSelection) => Promise<unknown>,
): Promise<boolean> {
  if (choice && !await saveMigrationChoice(choice, status, save)) return false
  await install(selection)
  return true
}

// The daemon's eligibility flag covers the platform and the installed build variant.
export function canMigrateToPackage(status: UpdateStatus | undefined, selection: UpdateSelection) {
  return !!status && !migrationUnsupported(status) && updatePanelMode(status) === 'installer' &&
    status.job?.state !== 'running' && !selection.rollback && !!status.checked_at &&
    !status.check_failed && status.latest === selection.target &&
    status.package_migration_available === true
}

// Build the exact request, or stop if the target or ownership no longer permits it.
export function releaseSelection(
  status: UpdateStatus | undefined,
  release: Pick<UpdateSelection, 'target' | 'rollback'>,
  migrate: boolean,
): UpdateSelection | undefined {
  if (!status || !updatesAvailable(status) || status.job?.state === 'running') return
  const { target, rollback } = release
  if (rollback) return !status.package_managed && target === status.previous ? { target, rollback } : undefined
  if (target !== status.latest || status.check_failed) return
  if (status.package_managed) return { target, rollback }
  if (!migrate || canMigrateToPackage(status, release)) return { target, rollback, migrate_to_package: migrate }
}
