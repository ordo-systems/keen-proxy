package daemon

import (
	"context"
	"crypto/rand"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/configstore"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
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
	if _, changed := stageRefreshedConfig(d.cfg, id, servers); !changed {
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
	return d.applyPendingLocked(ctx, id, false)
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
	next, changed := stageRefreshedConfig(d.cfg, id, p.servers)
	st.pending = nil
	if !changed {
		return nil
	}
	err := d.applySubscriptionConfigLocked(ctx, next, id, p.reason, force)
	if err != nil && !errors.Is(err, ErrConfigNotSaved) {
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
	// Once the list is live, even if unsaved, only the YAML write can retry.
	st.applyFailures = 0
	st.nextApplyRetry = time.Time{}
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
	if err != nil && !errors.Is(err, ErrConfigNotSaved) {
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

// stageRefreshedConfig materializes parsed servers as member connections.
// Full profiles and unambiguous 1.0 JSON projections retain user intent.
// A credential rotation can carry intent only when unambiguous. Engine restarts
// are decided later from the compiled input and the live-flow checks.
func stageRefreshedConfig(cfg *model.Config, subID string, servers []subscription.Server) (*model.Config, bool) {
	next := cfg.Clone()
	sub := next.SubscriptionByID(subID)
	backupIndex := make(map[string]int, len(sub.ManualBackups))
	for i, id := range sub.ManualBackups {
		backupIndex[id] = i
	}
	clear(sub.ManualBackups)
	// Only unambiguous matches may inherit a position in the manual order.
	remap := func(previousID, id string) {
		if sub.Selected == previousID {
			sub.Selected = id
		}
		if i, ok := backupIndex[previousID]; ok {
			sub.ManualBackups[i] = id
		}
	}

	index := refreshMemberIndex{
		old:          make(map[string]model.Connection),
		oldByProfile: make(map[[32]byte]string),
		used:         make(map[string]bool, len(next.Connections)),
		prefix:       subID + "-m-",
	}
	kept, insert := index.partition(next.Connections, sub, backupIndex)
	fresh := index.materialize(subID, servers, remap)
	finishRefreshedSelection(sub, fresh)
	// Choose the initial manual member in feed order, then store a stable
	// order so subsequent provider reshuffles do not restart the engine.
	sort.Slice(fresh, func(i, j int) bool { return fresh[i].ID < fresh[j].ID })
	// slices.Insert sizes the result with an overflow check of its own.
	next.Connections = slices.Insert(kept, insert, fresh...)
	return next, !sameSubscription(*sub, *cfg.SubscriptionByID(subID)) || !sameRefreshedConnections(cfg.Connections, next.Connections)
}

// refreshMemberIndex tracks profile matches and reserves every existing ID,
// including standalone connections and members of other subscriptions.
type refreshMemberIndex struct {
	old                 map[string]model.Connection
	oldByProfile        map[[32]byte]string
	used                map[string]bool
	prefix              string
	hasIntent           bool
	hasLegacyJSONIntent bool
}

// partition leaves unrelated connections in their original order and locates
// the previous feed position (or the end for a new feed).
func (m *refreshMemberIndex) partition(conns []model.Connection, sub *model.Subscription, backupIndex map[string]int) ([]model.Connection, int) {
	kept := make([]model.Connection, 0, len(conns))
	insert := len(conns)
	for i, cn := range conns {
		m.used[cn.ID] = true
		if cn.Subscription != sub.ID {
			kept = append(kept, cn)
			continue
		}
		insert = min(insert, i)
		_, backup := backupIndex[cn.ID]
		m.indexOldMember(cn, sub.Selected, backup)
	}
	return kept, insert
}

func (m *refreshMemberIndex) indexOldMember(cn model.Connection, selected string, backup bool) {
	m.old[cn.ID] = cn
	key := (subscription.Server{Link: cn.Link, Outbound: cn.Outbound}).ProfileKey()
	if _, duplicate := m.oldByProfile[key]; duplicate {
		m.oldByProfile[key] = ""
	} else {
		m.oldByProfile[key] = cn.ID
	}
	if cn.Disabled || cn.ID == selected || backup {
		m.hasIntent = true
		if cn.Type == model.ConnSingBox && !strings.HasPrefix(cn.ID, m.prefix) {
			m.hasLegacyJSONIntent = true
		}
	}
}

// materialize keeps feed order until the initial manual selection is made.
func (m *refreshMemberIndex) materialize(subID string, servers []subscription.Server, remap func(string, string)) []model.Connection {
	var keys [][32]byte
	var legacyHandled map[string]bool
	if m.hasLegacyJSONIntent {
		keys, legacyHandled = matchLegacyJSONProfiles(m.old, m.oldByProfile, servers, m.prefix)
	}
	var rotated bool
	fresh := make([]model.Connection, 0, len(servers))
	exact := make([]bool, 0, len(servers))
	for i, s := range servers {
		var key [32]byte
		if keys != nil {
			key = keys[i]
		} else {
			key = s.ProfileKey()
		}
		previousID := m.oldByProfile[key]
		id := m.memberID(previousID)
		cn := refreshedConnection(s, subID, id)
		if prev, matched := m.old[previousID]; matched {
			cn.Disabled = prev.Disabled
			remap(previousID, id)
		} else {
			rotated = true
		}
		exact = append(exact, previousID != "")
		fresh = append(fresh, cn)
	}
	if rotated && m.hasIntent {
		carryRotationIntent(m.old, fresh, exact, legacyHandled, remap)
	}
	return fresh
}

// memberID reuses opaque IDs for exact matches. New persisted IDs must not
// reveal a fingerprint of credentials.
func (m *refreshMemberIndex) memberID(previousID string) string {
	if strings.HasPrefix(previousID, m.prefix) {
		return previousID
	}
	for {
		id := m.prefix + strings.ToLower(rand.Text())
		if !m.used[id] {
			m.used[id] = true
			return id
		}
	}
}

func refreshedConnection(s subscription.Server, subID, id string) model.Connection {
	cn := model.Connection{ID: id, Name: subscriptionServerName(s, id), Subscription: subID}
	if s.Link != "" {
		cn.Type, cn.Link = model.ConnLink, s.Link
	} else {
		cn.Type, cn.Outbound = model.ConnSingBox, s.Outbound
	}
	return cn
}

// finishRefreshedSelection discards unmatched backups without changing the
// remaining failover order and leaves a lost manual pin blocked.
func finishRefreshedSelection(sub *model.Subscription, fresh []model.Connection) {
	sub.ManualBackups = slices.DeleteFunc(sub.ManualBackups, func(id string) bool { return id == "" })
	if len(sub.ManualBackups) == 0 {
		sub.ManualBackups = nil
	}
	if sub.Mode != model.SubscriptionManual || sub.SelectionRequired {
		return
	}
	if sub.Selected == "" {
		if len(fresh) > 0 {
			// Only first materialization is allowed to make a manual choice.
			sub.Selected = fresh[0].ID
		}
		return
	}
	if !slices.ContainsFunc(fresh, func(cn model.Connection) bool { return cn.ID == sub.Selected }) {
		sub.Selected, sub.SelectionRequired = "", true
		sub.ManualBackups = nil
	}
}

// Profile changes get a new ID, so only membership and editable metadata
// matter when deciding whether to stage an apply.
func sameRefreshedConnections(a, b []model.Connection) bool {
	return slices.EqualFunc(a, b, func(a, b model.Connection) bool {
		return a.ID == b.ID && a.Name == b.Name && a.Disabled == b.Disabled && a.Subscription == b.Subscription
	})
}

// An omitted backup list and an empty array both mean a pinned primary.
func sameSubscription(a, b model.Subscription) bool {
	if !slices.Equal(a.ManualBackups, b.ManualBackups) {
		return false
	}
	a.ManualBackups, b.ManualBackups = nil, nil
	return reflect.DeepEqual(a, b)
}

func subscriptionServerName(s subscription.Server, fallback string) string {
	if s.Name != "" {
		return s.Name
	}
	if o, err := s.ParseOutbound(); err == nil {
		if host, _ := o["server"].(string); host != "" {
			return host
		}
	}
	return fallback
}

// matchLegacyJSONProfiles remaps legacy JSON match keys only when the old
// projection identifies one profile on each side, including profiles that did
// not gain options. An ambiguous legacy key must not fall through to credential
// rotation, nor may a successful match hand its intent to a second member.
func matchLegacyJSONProfiles(old map[string]model.Connection, oldByProfile map[[32]byte]string, servers []subscription.Server, prefix string) ([][32]byte, map[string]bool) {
	candidates := legacyJSONCandidates(old, oldByProfile, servers, prefix)
	if len(candidates) == 0 {
		return nil, nil
	}
	keys := make([][32]byte, len(servers))
	for i, s := range servers {
		key := s.ProfileKey()
		keys[i] = key
		if _, exists := candidates[key]; exists {
			candidates[key] = -1
		}
	}
	for _, cn := range old {
		s := subscription.Server{Link: cn.Link, Outbound: cn.Outbound}
		if key, added := s.LegacyJSONProfileKey(); added {
			if _, exists := candidates[key]; exists {
				candidates[key] = -1
			}
		}
	}
	handled := make(map[string]bool, len(candidates))
	for key, i := range candidates {
		id := oldByProfile[key]
		handled[id] = true
		delete(oldByProfile, key)
		if i >= 0 {
			oldByProfile[keys[i]] = id
		}
	}
	return keys, handled
}

// legacyJSONCandidates identifies old legacy members targeted by an expanded
// profile. A negative candidate records multiple such provider profiles.
func legacyJSONCandidates(old map[string]model.Connection, oldByProfile map[[32]byte]string, servers []subscription.Server, prefix string) map[[32]byte]int {
	candidates := make(map[[32]byte]int)
	for i, s := range servers {
		if key, added := s.LegacyJSONProfileKey(); added {
			id := oldByProfile[key]
			if id == "" || old[id].Type != model.ConnSingBox || strings.HasPrefix(id, prefix) {
				continue
			}
			if _, duplicate := candidates[key]; duplicate {
				candidates[key] = -1
			} else {
				candidates[key] = i
			}
		}
	}
	return candidates
}

// carryRotationIntent matches credentials changed on an otherwise identical
// profile, and only when that profile is unique on both sides. Stronger profile
// matches, including legacy projections, take precedence.
func carryRotationIntent(old map[string]model.Connection, fresh []model.Connection, exact []bool, legacyHandled map[string]bool, remap func(string, string)) {
	oldIDs := uniqueRotationIDs(old)
	newIndices := make(map[string]int, len(fresh))
	for i, cn := range fresh {
		if key := connectionRotationKey(cn); oldIDs[key] != "" {
			if _, duplicate := newIndices[key]; duplicate {
				newIndices[key] = -1
			} else {
				newIndices[key] = i
			}
		}
	}
	for key, i := range newIndices {
		if i < 0 || exact[i] || legacyHandled[oldIDs[key]] {
			continue
		}
		cn := &fresh[i]
		prev := old[oldIDs[key]]
		cn.Disabled = prev.Disabled
		remap(prev.ID, cn.ID)
	}
}

// uniqueRotationIDs records the old member ID for each unambiguous rotation
// key; an empty ID excludes duplicate keys.
func uniqueRotationIDs(old map[string]model.Connection) map[string]string {
	ids := make(map[string]string, len(old))
	for id, cn := range old {
		if key := connectionRotationKey(cn); key != "" {
			if _, duplicate := ids[key]; duplicate {
				ids[key] = ""
			} else {
				ids[key] = id
			}
		}
	}
	return ids
}

// connectionRotationKey keeps endpoint and transport identity without client
// credentials. Raw outbounds can be shared with the provider's parsed result.
func connectionRotationKey(cn model.Connection) string {
	s := subscription.Server{Link: cn.Link, Outbound: cn.Outbound}
	o, err := s.ParseOutbound()
	host, _ := o["server"].(string)
	if err != nil || host == "" || (o["server_port"] == nil && o["server_ports"] == nil) {
		return ""
	}
	identity := maps.Clone(o)
	for _, field := range [...]string{"tag", "uuid", "username", "password", "auth", "auth_str", "obfs_password"} {
		delete(identity, field)
	}
	if fields, ok := o["obfs"].(map[string]any); ok {
		if _, hasPassword := fields["password"]; hasPassword {
			fields = maps.Clone(fields)
			delete(fields, "password")
			identity["obfs"] = fields
		}
	}
	raw, err := json.Marshal(identity)
	if err != nil {
		return ""
	}
	return string(raw)
}

// pickSubscription chooses the active member. Manual mode uses the explicit
// order or stays pinned without backups; auto mode keeps a healthy current
// member unless another is clearly faster, and moves to the best responsive
// member once the current is down.
func pickSubscription(sc compile.SubscriptionChain, cur string, hs map[string]*health, now time.Time, downAfter, upAfter time.Duration) string {
	if len(sc.ManualOrder) > 0 {
		return pick(sc.ManualOrder, cur, hs, now, downAfter, upAfter)
	}
	if sc.Mode == model.SubscriptionManual || len(sc.Members) == 0 || sc.Members[0] == model.TargetBlock {
		return sc.DefaultMember()
	}
	if !slices.Contains(sc.Members, cur) {
		cur = sc.Members[0]
	}
	best, bestLatency := fastestSubscriptionMember(sc.Members, hs)
	if best != "" && shouldSwitchSubscription(hs[cur], bestLatency, now, downAfter) {
		return best
	}
	return cur
}

// fastestSubscriptionMember considers confirmed successes and keeps the first
// member on a latency tie.
func fastestSubscriptionMember(members []string, hs map[string]*health) (string, time.Duration) {
	best := ""
	var bestLatency time.Duration
	for _, m := range members {
		h := hs[m]
		if !h.healthy() {
			continue
		}
		if best == "" || h.latency < bestLatency {
			best, bestLatency = m, h.latency
		}
	}
	return best, bestLatency
}

// shouldSwitchSubscription treats an inconclusive probe as neither up nor down
// and requires a substantial latency improvement over a responsive current.
func shouldSwitchSubscription(current *health, bestLatency time.Duration, now time.Time, downAfter time.Duration) bool {
	if !current.healthy() {
		return current.down(now, downAfter)
	}
	return bestLatency*2 < current.latency && current.latency-bestLatency > 50*time.Millisecond
}

// switchSubscriptionsLocked selects each subscription's active member.
func (d *Daemon) switchSubscriptionsLocked(now time.Time) {
	downAfter := time.Duration(d.cfg.Failover.DownAfter) * time.Second
	upAfter := time.Duration(d.cfg.Failover.UpAfter) * time.Second
	for _, sc := range d.subChains {
		cur := d.active[sc.ID]
		next := pickSubscription(sc, cur, d.health, now, downAfter, upAfter)
		if next == "" || next == cur {
			continue
		}
		if !d.eng.Select(sc.Tag, next) {
			d.log.Error("subscription selector did not switch", "subscription", sc.ID, "to", next)
			continue
		}
		d.active[sc.ID] = next
		d.log.Info("subscription switched server", "subscription", sc.ID, "from", cur, "to", next)
		d.audit("subscription", "Subscription server selected", sc.ID, "ok",
			fmt.Sprintf("«%s» now routes via «%s»", d.subscriptionName(sc.ID), d.connName(next)))
	}
}

func (d *Daemon) subscriptionName(id string) string {
	if s := d.cfg.SubscriptionByID(id); s != nil && s.Name != "" {
		return s.Name
	}
	return id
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
