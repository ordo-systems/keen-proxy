package daemon

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/configstore"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
	"github.com/ordo-systems/keen-proxy/internal/subscription/members"
	"golang.org/x/sys/unix"
)

// MaxConfigJSONBytes is the JSON request limit for a complete operator
// configuration. Feed updates must leave that configuration API-editable.
const MaxConfigJSONBytes = 8 << 20

// errInvalidRevision marks a staged feed that cannot apply against the
// current config. Retrying it every tick would block all future fetches, so
// it is discarded with backoff instead.
var errInvalidRevision = errors.New("invalid subscription revision")

// ErrStaleRevision reports a refresh or Apply-now request whose source,
// configuration, or staged list is no longer current.
var ErrStaleRevision = errors.New("subscription revision is stale")

// subState tracks one applied source generation. Replacing it cancels any
// in-flight fetch and invalidates its result even if the URL changes back.
type subState struct {
	lastCheck   time.Time
	lastUpdated time.Time
	err         string
	userinfo    *subscription.Userinfo
	pending     *pendingSubscriptionUpdate
	cancelFetch context.CancelFunc // non-nil while this generation is refreshing
	failures    int
	nextRetry   time.Time
	healthFetch time.Time
	// applyFailures backs off transient activation failures without starving
	// later downloads: a stuck revision must not stop the feed refreshing.
	applyFailures  int
	nextApplyRetry time.Time
}

// pendingSubscriptionUpdate is a fetched server list waiting for an idle
// window so the engine restart does not drop live calls and streams. It keeps
// servers, not a full config: applying rebases them onto the current config so
// user edits made while waiting are never overwritten.
type pendingSubscriptionUpdate struct {
	servers  []subscription.Server
	since    time.Time
	reason   string // periodic, health, manual, initial
	revision string // unique to this staging, not a content hash
}

// subscriptionTickInterval bounds how often due checks and idle retries run.
const subscriptionTickInterval = 15 * time.Second

// healthFetchCooldown separates failure-triggered fetches of one subscription.
const healthFetchCooldown = time.Minute

func (d *Daemon) wakeSubs() {
	select {
	case d.subWake <- struct{}{}:
	default:
	}
}

// runSubscriptions refreshes feeds and applies staged updates until ctx ends.
func (d *Daemon) runSubscriptions(ctx context.Context) {
	d.subscriptionTick(ctx)
	tick := time.NewTicker(subscriptionTickInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-d.subWake:
		}
		d.subscriptionTick(ctx)
	}
}

// subscriptionTick applies staged updates and fetches feeds that are due.
func (d *Daemon) subscriptionTick(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	for _, id := range d.prepareSubscriptionTick(ctx) {
		if ctx.Err() != nil {
			return
		}
		d.refreshSubscription(ctx, id, "periodic")
	}
}

// prepareSubscriptionTick completes maintenance and snapshots the due feeds
// in configuration order, all before releasing the lock for refreshes.
func (d *Daemon) prepareSubscriptionTick(ctx context.Context) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil || d.startupBlocked != nil || d.closed {
		return nil
	}
	d.retryPersistLocked()
	d.retireRemovedLocked()
	now := time.Now()
	var due []string
	for _, s := range d.cfg.Subscriptions {
		if s.Disabled {
			continue
		}
		st := d.subStateLocked(s.ID)
		d.applyPendingLocked(ctx, s.ID, false)
		if d.subscriptionRefreshDueLocked(s, st, now) {
			due = append(due, s.ID)
		}
	}
	return due
}

// subscriptionRefreshDueLocked prefers initial and periodic checks, and
// leaves downloads eligible even when activation has its own backoff.
func (d *Daemon) subscriptionRefreshDueLocked(s model.Subscription, st *subState, now time.Time) bool {
	if st.cancelFetch != nil || now.Before(st.nextRetry) {
		return false
	}
	if st.pending == nil && len(d.cfg.SubscriptionMembers(s.ID)) == 0 {
		return true
	}
	if !s.AutoUpdate {
		return false
	}
	return st.lastCheck.IsZero() ||
		now.Sub(st.lastCheck) >= time.Duration(s.RefreshInterval)*time.Second ||
		d.reserveSubscriptionHealthRefreshLocked(s.ID, st, now)
}

// reserveSubscriptionHealthRefreshLocked consumes the cooldown when a feed
// is scheduled, using configured references rather than observed traffic.
func (d *Daemon) reserveSubscriptionHealthRefreshLocked(id string, st *subState, now time.Time) bool {
	if d.subscriptionInUseLocked(id) && d.subscriptionDownLocked(id, now) && now.Sub(st.healthFetch) >= healthFetchCooldown {
		st.healthFetch = now
		return true
	}
	return false
}

func (d *Daemon) subStateLocked(id string) *subState {
	st := d.subs[id]
	if st == nil {
		st = &subState{}
		d.subs[id] = st
	}
	return st
}

// subscriptionInUseLocked reports whether routing currently targets the
// subscription, so failure-triggered refreshes only watch feeds that matter.
func (d *Daemon) subscriptionInUseLocked(id string) bool {
	cfg := d.cfg
	for _, g := range cfg.Groups {
		if !g.Disabled && g.Target == id {
			return true
		}
	}
	for _, n := range cfg.Networks {
		if n.Target == id {
			return true
		}
	}
	for _, cl := range cfg.Clients {
		if cl.Target == id {
			return true
		}
	}
	return cfg.DNS.Route == "connection" && cfg.DNS.Connection == id
}

// subscriptionDownLocked reports sustained failure of every enabled member.
func (d *Daemon) subscriptionDownLocked(id string, now time.Time) bool {
	members := d.cfg.ActiveSubscriptionMembers(id)
	if len(members) == 0 {
		return false
	}
	downAfter := time.Duration(d.cfg.Failover.DownAfter) * time.Second
	for _, m := range members {
		h := d.health[m]
		if h == nil || !h.down(now, downAfter) {
			return false
		}
	}
	return true
}

// RefreshSubscription fetches one feed now. A changed list waits for an idle
// window; only the revision-checked ApplyPendingSubscription may interrupt
// live traffic.
func (d *Daemon) RefreshSubscription(ctx context.Context, id string) error {
	return d.refreshSubscription(ctx, id, "manual")
}

// refreshSubscription fetches and stages one feed. The fetch runs without the
// daemon lock; staging re-checks that the subscription still exists with the
// same source and enabled state.
func (d *Daemon) refreshSubscription(ctx context.Context, id, reason string) error {
	d.mu.Lock()
	sub, st, err := d.admitSubscriptionRefreshLocked(id)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	fetchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	st.cancelFetch = cancel
	url, sendHWID := sub.URL, sub.SendHWID
	lan := d.cfg.LAN.IngressInterfaces()
	d.mu.Unlock()

	body, userinfo, err := d.fetchSubscriptionWithLAN(fetchCtx, url, sendHWID, subscription.AllowLocalLiteral, lan)
	var servers []subscription.Server
	if err == nil {
		servers, err = subscription.Parse(body)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.subs[id] != st {
		return fmt.Errorf("%w: subscription source changed while downloading", ErrStaleRevision)
	}
	st.cancelFetch = nil
	st.lastCheck = time.Now()
	if err != nil {
		st.err = err.Error()
		st.failures++
		st.nextRetry = time.Now().Add(fetchBackoff(st.failures))
		d.audit("subscription", "Subscription refresh failed", id, "error", err.Error())
		return err
	}
	st.err = ""
	st.failures = 0
	st.nextRetry = time.Time{}
	st.userinfo = userinfo
	next, changed := members.Refresh(d.cfg, id, servers)
	if !changed {
		// The feed confirms the live list: a superseded staged revision was
		// withdrawn by the provider and must not apply on a later idle tick.
		st.pending = nil
		return nil
	}
	if reason == "periodic" && len(d.cfg.SubscriptionMembers(id)) == 0 {
		reason = "initial"
	}
	if st.pending != nil && reflect.DeepEqual(st.pending.servers, servers) {
		// Keep the token and apply backoff of the same still-pending update.
		return d.applyPendingLocked(ctx, id, false)
	}
	st.pending = &pendingSubscriptionUpdate{servers: servers, since: time.Now(), reason: reason, revision: d.nextRevisionLocked()}
	st.applyFailures = 0
	st.nextApplyRetry = time.Time{}
	return d.applyPreparedPendingLocked(ctx, st, id, next, false)
}

// admitSubscriptionRefreshLocked checks whether the caller can reserve a
// fetch slot. The caller must take ownership before releasing the daemon lock.
func (d *Daemon) admitSubscriptionRefreshLocked(id string) (*model.Subscription, *subState, error) {
	if d.cfg == nil || d.closed {
		return nil, nil, fmt.Errorf("daemon is not running")
	}
	sub := d.cfg.SubscriptionByID(id)
	if sub == nil {
		return nil, nil, fmt.Errorf("unknown subscription %q", id)
	}
	if sub.Disabled {
		return nil, nil, fmt.Errorf("subscription %q is disabled", id)
	}
	st := d.subStateLocked(id)
	if st.cancelFetch != nil {
		return nil, nil, fmt.Errorf("subscription %q is already refreshing", id)
	}
	return sub, st, nil
}

// fetchBackoff spaces repeated download failures from 30 s up to 10 min.
func fetchBackoff(failures int) time.Duration {
	d := 30 * time.Second
	for i := 1; i < failures && d < 10*time.Minute; i++ {
		d *= 2
	}
	return min(d, 10*time.Minute)
}

// applyBackoff spaces repeated transient activation failures from 30 s up to
// 5 min. Unlike fetch backoff it never blocks downloads of the same feed.
func applyBackoff(failures int) time.Duration {
	d := 30 * time.Second
	for i := 1; i < failures && d < 5*time.Minute; i++ {
		d *= 2
	}
	return min(d, 5*time.Minute)
}

// applyPendingLocked applies a staged update once no live connection would be
// dropped, or immediately when force carries the operator's revision-checked
// confirmation. Metadata-only updates compile to identical engine input and
// apply immediately. Failed health probes never exempt established flows.
func (d *Daemon) applyPendingLocked(ctx context.Context, id string, force bool) error {
	st := d.subs[id]
	if st == nil || st.pending == nil || (!force && time.Now().Before(st.nextApplyRetry)) {
		return nil
	}
	p := st.pending
	// Rebase onto the current config so concurrent user edits survive.
	next, changed := members.Refresh(d.cfg, id, p.servers)
	if !changed {
		st.pending = nil
		return nil
	}
	return d.applyPreparedPendingLocked(ctx, st, id, next, force)
}

// applyPreparedPendingLocked activates a staged update whose member refresh
// already ran against the current config. It clears the staged list before
// activation and restores it only for retryable outcomes.
func (d *Daemon) applyPreparedPendingLocked(ctx context.Context, st *subState, id string, next *model.Config, force bool) error {
	p := st.pending
	st.pending = nil
	err := d.applySubscriptionConfigLocked(ctx, next, id, p.reason, force)
	if configApplied(err) {
		// Once the list is live, even if unsaved, only the YAML write can retry.
		st.applyFailures = 0
		st.nextApplyRetry = time.Time{}
		return err
	}
	if errors.Is(err, engine.ErrRestartDeferred) {
		// The old core kept running; retry the same revision next tick.
		st.pending = p
		return nil
	}
	st.err = err.Error()
	if errors.Is(err, errInvalidRevision) {
		// Keep the last good config and leave the next fetch eligible;
		// retrying a deterministically invalid revision would jam the
		// scheduler even after the provider publishes a valid list.
		st.failures++
		st.nextRetry = time.Now().Add(fetchBackoff(st.failures))
		d.audit("subscription", "Subscription update rejected", id, "error", err.Error())
		return err
	}
	// A transient environment failure backs off activation but keeps
	// downloads eligible, and never carries permission to interrupt live
	// traffic into later automatic retries.
	st.applyFailures++
	st.nextApplyRetry = time.Now().Add(applyBackoff(st.applyFailures))
	st.pending = p
	return err
}

// ApplyPendingSubscription applies the staged server list now, bypassing the
// idle gate for this one attempt. Both the config and staged list must match
// what the operator confirmed. It never re-downloads the feed, so the override
// works even when the provider has become unreachable.
func (d *Daemon) ApplyPendingSubscription(ctx context.Context, id, configRevision, pendingRevision string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil || d.closed {
		return fmt.Errorf("daemon is not running")
	}
	if configRevision == "" || configRevision != d.cfg.Revision {
		return fmt.Errorf("%w: reload the panel and review the current configuration", ErrStaleRevision)
	}
	if d.cfg.SubscriptionByID(id) == nil {
		return fmt.Errorf("unknown subscription %q", id)
	}
	st := d.subs[id]
	if st == nil || st.pending == nil || pendingRevision == "" || st.pending.revision != pendingRevision {
		return fmt.Errorf("%w: refresh the panel and review the current pending list", ErrStaleRevision)
	}
	if err := d.applyPendingLocked(ctx, id, true); err != nil {
		return err
	}
	if st.pending != nil {
		return fmt.Errorf("subscription %q update is still pending", id)
	}
	return nil
}

// applySubscriptionConfigLocked validates and activates a refreshed configuration.
func (d *Daemon) applySubscriptionConfigLocked(ctx context.Context, cfg *model.Config, id, reason string, force bool) error {
	// Compile assumes Validate already ran; a feed can materialize members
	// that are engine-valid but forbidden for the current routing targets,
	// and persisting those would break the next startup.
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("%w: %v", errInvalidRevision, err)
	}
	if err := d.checkRefreshedConfigSizeLocked(cfg); err != nil {
		return err
	}
	// The real apply compiles with the current network topology. Do not
	// classify failures from a topology-free preview as feed rejection.
	parent := d.runCtx
	if parent == nil {
		parent = context.Background()
	}
	actx, cancel := context.WithTimeout(parent, time.Minute)
	defer cancel()
	// Constructor-level validation against the active build: a lite core has
	// no VMess constructor, and staging such a feed would otherwise fail at
	// activation and jam every later download behind the rejected revision.
	// Validate profiles only: the full compiled config references rule-set
	// files that are not published until the apply below.
	validationRaw, err := compile.ConnectionValidationConfig(cfg)
	if err != nil {
		return fmt.Errorf("%w: the refreshed server list does not compile", errInvalidRevision)
	}
	if err := engine.Validate(actx, validationRaw); err != nil {
		return fmt.Errorf("%w: the core rejected the refreshed server list", errInvalidRevision)
	}
	if !force {
		actx = engine.WithRestartGate(actx, d.stats.Idle)
	}
	actx = WithActor(actx, Actor{Who: "subscription", From: id})
	err = d.applyConfigLocked(actx, cfg, true)
	if !configApplied(err) {
		return err
	}
	st := d.subStateLocked(id)
	st.lastUpdated = time.Now()
	st.err = ""
	if errors.Is(err, ErrConfigNotSaved) {
		d.audit("subscription", "Subscription updated", id, "warn", "server list refreshed ("+reason+"); configuration save pending")
		return err
	}
	d.audit("subscription", "Subscription updated", id, "ok", "server list refreshed ("+reason+")")
	return err
}

var errConfigJSONTooLarge = errors.New("configuration JSON too large")

type configJSONBudget int

func (b *configJSONBudget) Write(p []byte) (int, error) {
	if len(p) > int(*b) {
		return 0, errConfigJSONTooLarge
	}
	*b -= configJSONBudget(len(p))
	return len(p), nil
}

func (d *Daemon) checkRefreshedConfigSizeLocked(cfg *model.Config) error {
	snapshot := *cfg
	snapshot.Revision = d.revisionToken(d.revisionSeq + 1)
	// Match GET /api/config's v1 encoding, including the committed revision
	// and trailing newline. Stream into a bounded counter, not a second copy.
	budget := configJSONBudget(MaxConfigJSONBytes - 1)
	err := jsonv2.MarshalWrite(&budget, &snapshot, json.DefaultOptionsV1())
	switch {
	case errors.Is(err, errConfigJSONTooLarge):
		return fmt.Errorf("%w: the refreshed list would make the configuration exceed %d bytes; use a smaller feed or remove unused configuration and refresh again", errInvalidRevision, MaxConfigJSONBytes)
	case err != nil:
		return fmt.Errorf("%w: the refreshed list cannot be saved as JSON; check the feed format and refresh again", errInvalidRevision)
	default:
		return nil
	}
}

// SubscriptionInfo exposes feed state and runtime selection to the panel.
type SubscriptionInfo struct {
	Active        string                 `json:"active"`
	Members       []string               `json:"members"`
	LastCheck     time.Time              `json:"last_check,omitempty"`
	LastUpdated   time.Time              `json:"last_updated,omitempty"`
	Error         string                 `json:"error,omitempty"`
	Userinfo      *subscription.Userinfo `json:"userinfo,omitempty"`
	Pending       bool                   `json:"pending"`
	PendingSince  time.Time              `json:"pending_since,omitempty"`
	PendingReason string                 `json:"pending_reason,omitempty"`
	// PendingRevision binds Apply-now to the exact staged list the panel shows.
	PendingRevision string    `json:"pending_revision,omitempty"`
	NextCheck       time.Time `json:"next_check,omitempty"`
}

// subscriptionInfoLocked snapshots feed state while d.mu is held.
func (d *Daemon) subscriptionInfoLocked() map[string]SubscriptionInfo {
	if len(d.subChains) == 0 {
		return nil
	}
	out := map[string]SubscriptionInfo{}
	for _, sc := range d.subChains {
		info := SubscriptionInfo{Active: d.active[sc.ID], Members: sc.Members}
		if info.Active == "" {
			info.Active = sc.DefaultMember()
		}
		if st := d.subs[sc.ID]; st != nil {
			info.LastCheck, info.LastUpdated, info.Error, info.Userinfo = st.lastCheck, st.lastUpdated, st.err, st.userinfo
			if st.pending != nil {
				info.Pending, info.PendingSince, info.PendingReason = true, st.pending.since, st.pending.reason
				info.PendingRevision = st.pending.revision
			}
		}
		if s := d.cfg.SubscriptionByID(sc.ID); s != nil && s.AutoUpdate && !s.Disabled {
			base := info.LastCheck
			if base.IsZero() {
				base = d.started
			}
			info.NextCheck = base.Add(time.Duration(s.RefreshInterval) * time.Second)
		}
		out[sc.ID] = info
	}
	return out
}

// prepareSubscriptionChanges removes old-source members before validation
// when a URL is changed. Persisting the replacement as an empty feed both
// blocks old credentials and schedules the first download after a restart.
func prepareSubscriptionChanges(prev, next *model.Config) {
	if prev == nil {
		return
	}
	var changed map[string]bool
	for i := range next.Subscriptions {
		s := &next.Subscriptions[i]
		old := prev.SubscriptionByID(s.ID)
		if old == nil {
			continue
		}
		sourceChanged := old.URL != s.URL
		prepareManualSubscriptionSelection(old, s, sourceChanged)
		if sourceChanged {
			s.ManualBackups = nil
			if changed == nil {
				changed = make(map[string]bool)
			}
			changed[s.ID] = true
		}
	}
	if len(changed) > 0 {
		next.Connections = slices.DeleteFunc(next.Connections, func(cn model.Connection) bool { return changed[cn.Subscription] })
	}
}

// prepareManualSubscriptionSelection keeps a lost manual choice blocked and
// invalidates pins when the feed's source changes.
func prepareManualSubscriptionSelection(old, s *model.Subscription, sourceChanged bool) {
	if s.Mode != model.SubscriptionManual {
		return
	}
	if sourceChanged && (s.Selected != "" || old.Selected != "") {
		s.Selected, s.SelectionRequired = "", true
		return
	}
	if s.Selected == "" && old.SelectionRequired {
		s.SelectionRequired = true
	}
}

// syncSubscriptionSourcesLocked invalidates state only on commit, after the
// new configuration is known to be live (even if its save is still pending).
func (d *Daemon) syncSubscriptionSourcesLocked(prev, next *model.Config) {
	if prev == nil {
		return
	}
	for id, st := range d.subs {
		old, s := prev.SubscriptionByID(id), next.SubscriptionByID(id)
		if old == nil || s == nil || old.URL != s.URL || old.Disabled != s.Disabled || old.SendHWID != s.SendHWID {
			if st.cancelFetch != nil {
				st.cancelFetch()
			}
			delete(d.subs, id)
		}
	}
}

// retryPersistLocked retries an applied-but-unsaved configuration without
// another engine restart, so a transient YAML write failure cannot leave the
// router running credentials a reload would lose.
func (d *Daemon) retryPersistLocked() {
	if d.unsaved == nil {
		return
	}
	if d.unsaved != d.cfg {
		// A rollback or a newer apply superseded the unsaved draft.
		d.unsaved = nil
		return
	}
	if err := d.persistConfig(d.unsaved, false); err != nil {
		d.log.Debug("configuration still not saved", "reason", configstore.DiagnosticReason(err))
		return
	}
	d.unsaved = nil
	d.audit("system", "Configuration saved", "config", "ok", "deferred persistence succeeded")
}

// retireRemovedLocked drops tracker history and rule-set files for connection
// IDs removed from the config once their last flow closes, so repeated
// credential rotations do not grow router memory and disk without bound.
func (d *Daemon) retireRemovedLocked() {
	for tag := range d.retiredTags {
		if !d.stats.Retire(tag) {
			continue
		}
		delete(d.retiredTags, tag)
		if d.cfg.SubscriptionByID(tag) != nil {
			continue // a subscription may reuse this connection's class name
		}
		name := compile.FullClientRuleSetFilename(tag)
		if err := unix.Unlink(filepath.Join(d.opt.RuleSetDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			d.log.Warn("retired rule-set file not removed", "file", name, "err", err)
		}
	}
}

// trackRemovedConnectionsLocked records IDs dropped by a successful apply for
// later retirement.
func (d *Daemon) trackRemovedConnectionsLocked(prev, next *model.Config) {
	if prev == nil {
		return
	}
	kept := make(map[string]bool, len(next.Connections))
	for _, cn := range next.Connections {
		kept[cn.ID] = true
		delete(d.retiredTags, cn.ID)
	}
	for _, cn := range prev.Connections {
		if !kept[cn.ID] {
			if d.retiredTags == nil {
				d.retiredTags = map[string]bool{}
			}
			d.retiredTags[cn.ID] = true
		}
	}
}

func (d *Daemon) fetchSubscriptionWithLAN(ctx context.Context, url string, sendHWID bool, policy subscription.DestinationPolicy, lan []string) ([]byte, *subscription.Userinfo, error) {
	var secret string
	if sendHWID {
		var err error
		secret, err = d.loadInstallationSecret()
		if err != nil {
			return nil, nil, err
		}
	}
	return subscription.FetchWithLAN(ctx, url, secret, policy, lan)
}
