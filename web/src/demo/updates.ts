import release from './release.json' with { type: 'json' }
import { ApiError } from '../apiError.ts'
import type { UpdateInstallerLog, UpdatePreferences, UpdateSelection, UpdateStatus } from '../types'
import { canMigrateToPackage, migrationPreferred } from '../domain/updateConfirmation.ts'

// Display form matches release tags and ui-demo ldflags: v + unprefixed JSON version.
export function demoVersion(version = release.version): string {
  return version.startsWith('v') ? version : `v${version}`
}

// Clearly simulated build label. It is not a commit and changes with the installed demo version.
export function demoRevision(version: string): string {
  return `sim${version.replace(/\D/g, '')}`
}

function previousDemoVersion(version: string): string {
  const match = /^v(\d+)\.(\d+)\.(\d+)$/.exec(version)
  if (!match) return version
  let major = Number(match[1])
  let minor = Number(match[2])
  let patch = Number(match[3])
  if (patch > 0) patch -= 1
  else if (minor > 0) minor -= 1
  else if (major > 0) major -= 1
  return `v${major}.${minor}.${patch}`
}

const planned = demoVersion()
const initialPrevious = previousDemoVersion(planned)
const installDelayMs = 3000

function scheduled(prefs: UpdatePreferences, current: string, clock: string) {
  return prefs.enabled && current !== planned && prefs.time === clock.slice(11, 16)
}

function selectedRelease(selection: UpdateSelection, status: UpdateStatus) {
  const target = selection.rollback ? status.previous : status.latest
  if (!target || target !== selection.target || status.job?.state === 'running' ||
      (!selection.rollback && (!status.checked_at || status.check_failed)) ||
      (selection.rollback && selection.migrate_to_package !== undefined) ||
      (status.package_managed && selection.migrate_to_package !== undefined)) {
    throw new ApiError(409, 'The simulated update state changed')
  }
  return target
}

// Simulate the updater entirely in this page, including the daily clock check.
export function createDemoUpdates({ packageAvailable = true, checkFails = false } = {}) {
  let current = planned
  let previous = initialPrevious
  let managed = false
  let migrating = false
  let prefs: UpdatePreferences = { enabled: false, time: '04:00' }
  let job: UpdateStatus['job']
  let completeAt = 0
  let checkedAt: string | undefined

  function begin(target: string, now: number, migrate: boolean) {
    job = { state: 'running', target }
    migrating = migrate
    completeAt = now + installDelayMs
  }

  function advance(now: number, clock: string) {
    if (job?.state === 'running') {
      if (now >= completeAt) {
        previous = current
        current = job.target
        managed ||= migrating
        migrating = false
        job = { state: 'success', target: current }
      }
      return
    }
    if (scheduled(prefs, current, clock)) {
      checkedAt = clock
      const migrate = !managed && migrationPreferred(prefs)
      if (!checkFails && (!migrate || packageAvailable)) begin(planned, now, migrate)
    }
  }

  function status(): UpdateStatus {
    const now = Date.now()
    const clock = new Date(now).toISOString()
    advance(now, clock)
    const latest = checkedAt && !checkFails && current !== planned ? planned : undefined
    const statusPrefs = managed ? { enabled: prefs.enabled, time: prefs.time } : { ...prefs }
    return {
      available: !migrating, demo: true, current, previous: managed || migrating ? undefined : previous,
      package_managed: managed,
      package_transaction_pending: migrating,
      package_migration_available: packageAvailable && !managed && !!latest && job?.state !== 'running',
      latest, checked_at: checkedAt, check_failed: !!checkedAt && checkFails,
      prefs: statusPrefs, job: job && { ...job }, router_time: clock,
    }
  }

  function install(selection: UpdateSelection): UpdateStatus {
    const state = status()
    const target = selectedRelease(selection, state)
    const migrate = !managed && !selection.rollback && (selection.migrate_to_package ?? migrationPreferred(prefs))
    if (migrate && !canMigrateToPackage(state, selection)) {
      throw new ApiError(409, 'No compatible simulated package for this release')
    }
    if (selection.rollback) prefs.enabled = false
    begin(target, Date.now(), migrate)
    return status()
  }

  function save(next: UpdatePreferences): UpdateStatus {
    if (status().job?.state === 'running' || (managed && next.migrate_to_package !== undefined)) {
      throw new ApiError(409, 'The simulated update state changed')
    }
    if (!/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(next.time)) {
      throw new ApiError(400, 'Expected time in HH:MM format')
    }
    prefs = { ...prefs, ...next }
    return status()
  }

  function check(): UpdateStatus {
    checkedAt = new Date().toISOString()
    return status()
  }

  function log(): UpdateInstallerLog {
    const state = status()
    if (!state.job) return { available: false, content: '' }
    const target = state.job.target
    const lines = [
      `[demo] Starting KeenProxy update to ${target}...`,
      '[demo] Checking target architecture: arm64 (lite)',
      `[demo] Downloading release archive for ${target}...`,
      '[demo] Verifying SHA256 checksum...',
    ]
    if (migrating || managed) {
      lines.push('[demo] Switching installation to Entware opkg package...')
    }
    if (state.job.state === 'success') {
      lines.push(
        `[demo] Installing ${target}...`,
        '[demo] Restarting keen-proxy service...',
        `[demo] Update to ${target} completed successfully.`,
      )
    } else if (state.job.state === 'failed') {
      lines.push(`[demo] ERROR: Simulated installation of ${target} failed.`)
    }
    return { available: true, content: `${lines.join('\n')}\n` }
  }

  return { status, check, install, save, log }
}
