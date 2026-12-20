package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

var ErrNativeSRSUnknown = errors.New("native SRS URL source no longer exists")

// ErrNativeSRSActivationBlocked keeps a different version from replacing the
// live policy while startup recovery or a pending rollback owns activation.
// Fetching and staging remain available; only activation is refused.
var ErrNativeSRSActivationBlocked = errors.New("native SRS activation requires completed startup recovery")

const nativeSRSRefreshInterval = 24 * time.Hour

// NativeSRSDiagnostic contains a safe validation or fetch message for the panel.
type NativeSRSDiagnostic string

func (e NativeSRSDiagnostic) Error() string { return string(e) }

// NativeSRSStatus reports what is active independently of download progress.
type NativeSRSStatus struct {
	ID               string `json:"id"`
	ActiveDigest     string `json:"active_digest,omitempty"`
	ActiveRuleCount  int    `json:"active_rule_count,omitempty"` // Rule nodes in ActiveDigest, including nested rules.
	PendingDigest    string `json:"pending_digest,omitempty"`
	CheckedAt        int64  `json:"checked_at,omitempty"`
	ActiveAt         int64  `json:"active_at,omitempty"`
	Error            string `json:"error,omitempty"`
	RecoveryRequired bool   `json:"recovery_required,omitempty"`

	// Only reuse status when it belongs to the applied source generation.
	source                model.NativeRuleSet
	failures              int
	pendingGeoSiteVersion uint64 // DAT snapshot used to stage PendingDigest.
}

// FetchNativeSRS stages public HTTPS data for the draft, without applying it.
func (d *Daemon) FetchNativeSRS(ctx context.Context, url string) (string, error) {
	if !d.nativeSRSWork.TryLock() {
		return "", ErrNativeSRSBusy
	}
	defer d.nativeSRSWork.Unlock()
	return d.fetchNativeSRS(ctx, url)
}

func (d *Daemon) fetchNativeSRS(ctx context.Context, url string) (string, error) {
	d.mu.Lock()
	if err := d.applyAdmissionLocked(ctx); err != nil {
		d.mu.Unlock()
		return "", err
	}
	if d.cfg == nil {
		d.mu.Unlock()
		return "", ErrConfigStarting
	}
	lan := d.cfg.LAN.IngressInterfaces()
	d.mu.Unlock()
	data, err := subscription.FetchNativeSRS(ctx, url, resourceexchange.MaxNativeSRSBytes, lan)
	if err != nil {
		d.logFeedDestinationDenied("native_srs", err)
		return "", NativeSRSDiagnostic(err.Error())
	}
	return d.stageNativeSRS(ctx, data)
}

func nativeSRSSource(cfg *model.Config, id string) (model.NativeRuleSet, bool) {
	if cfg != nil {
		for _, source := range cfg.NativeRuleSets {
			if source.ID == id {
				return source, true
			}
		}
	}
	return model.NativeRuleSet{}, false
}

func (d *Daemon) NativeSRSStatuses() []NativeSRSStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	result := []NativeSRSStatus{}
	if d.cfg == nil {
		return result
	}
	for _, source := range d.cfg.NativeRuleSets {
		state := d.nativeSRSState[source.ID]
		if state.source != source {
			state = NativeSRSStatus{ID: source.ID}
		}
		state.RecoveryRequired = d.apply.startupNativeSRSRecoveryLocked()
		if !d.apply.isStartupBlockedLocked() && d.apply.rollbackPendingLocked() == nil && d.planOn {
			state.ActiveDigest = source.Digest
			state.ActiveRuleCount = d.nativeSRSRuleCounts[source.Digest]
			if state.Error == "" && d.apply.unsavedLocked() == d.cfg {
				state.Error = "native SRS active but configuration save is pending"
			}
		}
		result = append(result, state)
	}
	return result
}

func (d *Daemon) syncNativeSRSLocked(cfg *model.Config) {
	if len(cfg.NativeRuleSets) != 0 && d.nativeSRSState == nil {
		d.nativeSRSState = make(map[string]NativeSRSStatus, len(cfg.NativeRuleSets))
	}
	for id, state := range d.nativeSRSState {
		if current, ok := nativeSRSSource(cfg, id); !ok || state.source != current {
			delete(d.nativeSRSState, id)
		}
	}
	for _, source := range cfg.NativeRuleSets {
		if _, ok := d.nativeSRSState[source.ID]; !ok {
			d.nativeSRSState[source.ID] = NativeSRSStatus{ID: source.ID, ActiveAt: time.Now().Unix(), source: source}
		}
	}
}

// RefreshNativeSRS refreshes an applied URL source without disturbing a live
// policy if fetching, validating, or activating the candidate fails.
func (d *Daemon) RefreshNativeSRS(ctx context.Context, id string) error {
	return d.refreshNativeSRS(ctx, id, true)
}

func (d *Daemon) refreshNativeSRS(ctx context.Context, id string, fetch bool) error {
	if !d.nativeSRSWork.TryLock() {
		return ErrNativeSRSBusy
	}
	defer d.nativeSRSWork.Unlock()
	d.mu.Lock()
	source, _ := nativeSRSSource(d.cfg, id)
	if source.URL == "" {
		d.mu.Unlock()
		return ErrNativeSRSUnknown
	}
	state := d.nativeSRSState[id]
	if state.source != source {
		state = NativeSRSStatus{ID: id, source: source}
	}
	revision := d.cfg.Revision
	blocked := d.nativeSRSActivationBlockedLocked()
	d.mu.Unlock()
	if blocked {
		return ErrNativeSRSActivationBlocked
	}

	digest, pendingVersion, err := d.nativeSRSRefreshCandidate(ctx, &state, fetch)
	d.mu.Lock()
	defer d.mu.Unlock()
	// A missing lookup returns the zero source, not the captured URL source.
	if current, _ := nativeSRSSource(d.cfg, id); current != source || d.cfg.Revision != revision {
		return ErrNativeSRSUnknown
	}
	if d.nativeSRSState == nil {
		d.nativeSRSState = make(map[string]NativeSRSStatus)
	}
	defer func() { d.nativeSRSState[id] = state }()
	return d.finishNativeSRSRefreshLocked(ctx, &state, digest, pendingVersion, err)
}

func (d *Daemon) nativeSRSActivationBlockedLocked() bool {
	return d.apply.isStartupBlockedLocked() || d.apply.rollbackPendingLocked() != nil
}

// nativeSRSRefreshCandidate runs with nativeSRSWork held but without mu so
// fetching and GeoSite compilation don't hold up configuration changes.
func (d *Daemon) nativeSRSRefreshCandidate(ctx context.Context, state *NativeSRSStatus, fetch bool) (string, uint64, error) {
	source := state.source
	now := time.Now()
	if !fetch && state.PendingDigest != "" &&
		(source.GeoSiteTags == "" || !d.geoSitePendingNeedsCheck(now, *state)) {
		return state.PendingDigest, state.pendingGeoSiteVersion, nil
	}
	state.CheckedAt = now.Unix()
	if source.GeoSiteTags == "" {
		digest, err := d.fetchNativeSRS(ctx, source.URL)
		return digest, state.pendingGeoSiteVersion, err
	}
	if fetch {
		d.closeGeoSite()
	}
	digest, err := d.stageGeoSite(ctx, source.URL, strings.Split(source.GeoSiteTags, ","))
	if err != nil {
		return digest, state.pendingGeoSiteVersion, err
	}
	return digest, d.geoSite.generation, nil
}

// finishNativeSRSRefreshLocked reports fetch outcomes before checking whether
// a different digest can replace the still-current live source.
func (d *Daemon) finishNativeSRSRefreshLocked(ctx context.Context, state *NativeSRSStatus, digest string, pendingVersion uint64, err error) error {
	if err != nil {
		state.Error = err.Error()
		var unavailable *resourceexchange.GeoSiteTagUnavailableError
		if errors.As(err, &unavailable) {
			state.PendingDigest, state.pendingGeoSiteVersion = "", 0
			state.failures = 0 // This catalog was read successfully; use the regular interval.
		} else {
			state.failures++
		}
		return err
	}
	if digest == state.source.Digest {
		state.PendingDigest, state.Error = "", ""
		state.pendingGeoSiteVersion = 0
		state.failures = 0
		return nil
	}
	// Recovery may have begun while the candidate was fetched. Keep the staged
	// digest pending so the next unblocked refresh does not download it again.
	if d.nativeSRSActivationBlockedLocked() {
		state.keepNativeSRSPending(digest, pendingVersion)
		return ErrNativeSRSActivationBlocked
	}
	return d.activateNativeSRSLocked(ctx, state, digest, pendingVersion)
}

// activateNativeSRSLocked uses the same restart gate and rollback as other
// configuration changes that must protect established traffic.
func (d *Daemon) activateNativeSRSLocked(ctx context.Context, state *NativeSRSStatus, digest string, pendingVersion uint64) error {
	id := state.source.ID
	cfg := *d.cfg
	cfg.NativeRuleSets = slices.Clone(cfg.NativeRuleSets)
	for i := range cfg.NativeRuleSets {
		if cfg.NativeRuleSets[i].ID == id {
			cfg.NativeRuleSets[i].Digest = digest
			break
		}
	}
	actx := WithActor(engine.WithRestartGate(ctx, d.stats.Idle), Actor{Who: "native SRS", From: id})
	err := d.applyConfigLocked(actx, &cfg, true)
	if errors.Is(err, engine.ErrRestartDeferred) {
		state.keepNativeSRSPending(digest, pendingVersion)
		return nil
	}
	state.PendingDigest, state.pendingGeoSiteVersion = "", 0
	if !configApplied(err) {
		state.Error = "native SRS activation failed; previous version retained"
		state.failures++
		return NativeSRSDiagnostic(state.Error)
	}
	state.source, _ = nativeSRSSource(d.cfg, id)
	state.ActiveAt, state.Error = time.Now().Unix(), ""
	state.failures = 0
	if err != nil {
		return fmt.Errorf("%w: native SRS active version was not saved", ErrConfigNotSaved)
	}
	return nil
}

// keepNativeSRSPending lets scheduled retries reuse verified GeoSite evidence
// instead of treating late recovery or live traffic as a failed check.
func (state *NativeSRSStatus) keepNativeSRSPending(digest string, pendingVersion uint64) {
	state.PendingDigest, state.pendingGeoSiteVersion, state.Error = digest, pendingVersion, ""
	if state.source.GeoSiteTags != "" {
		state.failures = 0
	}
}

// A pending candidate can outlive the five-minute cache, but not a full
// refresh interval or newer evidence from the same catalog.
func (d *Daemon) geoSitePendingNeedsCheck(now time.Time, state NativeSRSStatus) bool {
	return state.failures > 0 || state.pendingGeoSiteVersion == 0 ||
		d.geoSiteGeneration(state.source.URL) > state.pendingGeoSiteVersion ||
		now.Sub(time.Unix(state.CheckedAt, 0)) >= nativeSRSRefreshInterval
}

func (d *Daemon) runNativeSRSUpdates(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	defer func() {
		d.nativeSRSWork.Lock()
		defer d.nativeSRSWork.Unlock()
		d.closeGeoSite()
	}()
	for {
		d.expireGeoSiteCache()
		for _, id := range d.dueNativeSRSIDs() {
			if ctx.Err() != nil {
				return
			}
			err := d.refreshNativeSRS(ctx, id, false)
			d.warnNativeSRSRefreshError(ctx, id, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Unlike shutdown, periodic expiry must not wait for another catalog user.
func (d *Daemon) expireGeoSiteCache() {
	if d.nativeSRSWork.TryLock() {
		defer d.nativeSRSWork.Unlock()
		if !time.Now().Before(d.geoSite.expires) {
			d.closeGeoSite()
		}
	}
}

// dueNativeSRSIDs snapshots eligible sources in configuration order. Each
// refresh rechecks its admission independently after the config lock is released.
func (d *Daemon) dueNativeSRSIDs() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil || d.nativeSRSActivationBlockedLocked() {
		return nil
	}
	now := time.Now()
	var due []string
	for _, source := range d.cfg.NativeRuleSets {
		if source.URL == "" {
			continue
		}
		state := d.nativeSRSState[source.ID]
		if state.source != source {
			state = NativeSRSStatus{}
		}
		if state.CheckedAt == 0 {
			if info, err := os.Stat(model.NativeRuleSetPath(d.nativeSRSDir, source.Digest)); err == nil {
				state.CheckedAt = info.ModTime().Unix()
			}
		}
		if nativeSRSRefreshDue(now, state) {
			due = append(due, source.ID)
		}
	}
	return due
}

// Busy work, changed sources, and activation recovery are routine deferrals.
func (d *Daemon) warnNativeSRSRefreshError(ctx context.Context, id string, err error) {
	if err != nil && !errors.Is(err, ErrNativeSRSBusy) &&
		!errors.Is(err, ErrNativeSRSUnknown) && !errors.Is(err, ErrNativeSRSActivationBlocked) && ctx.Err() == nil {
		d.log.Warn("refresh native SRS", "id", id, "err", err)
	}
}

func nativeSRSRefreshDue(now time.Time, state NativeSRSStatus) bool {
	if state.PendingDigest != "" && (state.source.GeoSiteTags == "" || state.failures == 0) {
		return true
	}
	interval := nativeSRSRefreshInterval
	if state.failures > 0 {
		interval = fetchBackoff(state.failures)
	}
	return now.Sub(time.Unix(state.CheckedAt, 0)) >= interval
}
