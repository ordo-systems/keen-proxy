package daemon

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPendingSubscriptionConfirmation(t *testing.T) {
	const (
		configToken   = "config-current"
		pendingToken  = "list-current"
		configMessage = "reload the panel and review the current configuration"
		listMessage   = "refresh the panel and review the current pending list"
	)
	fixture := func() *Daemon {
		const link = "trojan://synthetic@member.example.invalid:443#Member"
		cfg := &model.Config{
			Subscriptions: []model.Subscription{{ID: "feed", URL: "https://provider.example.invalid/feed", Mode: model.SubscriptionAuto}},
			Connections: []model.Connection{
				// Stop before engine validation if a regression tries to apply
				// a changed list instead of recognizing the unchanged one.
				{ID: "legacy", Type: model.ConnLink, Link: "trojan://synthetic@legacy.example.invalid:443?marker=%zz"},
				{ID: "feed-m-one", Name: "Member", Type: model.ConnLink, Link: link, Subscription: "feed"},
			},
		}
		cfg.Defaults()
		cfg.Revision = configToken
		return &Daemon{
			cfg: cfg,
			subscriptions: subscriptionRuntime{
				subChains: []compile.SubscriptionChain{{ID: "feed", Members: []string{"feed-m-one"}}},
				subs: map[string]*subState{"feed": {pending: &pendingSubscriptionUpdate{
					revision: pendingToken,
					reason:   "periodic",
					since:    time.Unix(200, 0),
					servers:  []subscription.Server{{Name: "Member", Link: link}},
				}}},
			},
		}
	}

	for _, tc := range []struct {
		name                string
		id, config, pending string
		stale               bool
		diagnostic          string
		setup               func(*Daemon)
	}{
		{"no config takes precedence", "missing", "", "", false, "daemon is not running", func(d *Daemon) { d.cfg = nil }},
		{"closed takes precedence", "missing", "", "", false, "daemon is not running", func(d *Daemon) { d.closed = true }},
		{"stale config precedes feed lookup", "missing", "config-old", "list-old", true, configMessage, nil},
		{"empty config cannot confirm", "feed", "", pendingToken, true, configMessage, func(d *Daemon) { d.cfg.Revision = "" }},
		{"unknown feed precedes list lookup", "missing", configToken, "list-old", false, `unknown subscription "missing"`, nil},
		{"no feed state", "feed", configToken, pendingToken, true, listMessage, func(d *Daemon) { delete(d.subscriptions.subs, "feed") }},
		{"nothing staged", "feed", configToken, pendingToken, true, listMessage, func(d *Daemon) { d.subscriptions.subs["feed"].pending = nil }},
		{"empty list token cannot confirm", "feed", configToken, "", true, listMessage, func(d *Daemon) { d.subscriptions.subs["feed"].pending.revision = "" }},
		{"stale list token", "feed", configToken, "list-old", true, listMessage, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := fixture()
			if tc.setup != nil {
				tc.setup(d)
			}
			beforeConfig, beforeStatus := d.Config(), d.Status(t.Context())
			err := d.ApplyPendingSubscription(t.Context(), tc.id, tc.config, tc.pending)
			require.Error(t, err, "confirmation error")
			if tc.stale {
				require.ErrorIs(t, err, ErrStaleRevision, "confirmation error")
			} else {
				require.NotErrorIs(t, err, ErrStaleRevision, "confirmation error")
			}
			require.True(t, strings.HasSuffix(err.Error(), tc.diagnostic), "confirmation error = %v, want diagnostic %q", err, tc.diagnostic)
			require.Equal(t, beforeConfig, d.Config(), "rejected confirmation changed the applied configuration")
			require.Equal(t, beforeStatus, d.Status(t.Context()), "rejected confirmation changed the status")
		})
	}

	checkConsumed := func(t *testing.T, d *Daemon, before *model.Config) {
		t.Helper()
		status := d.Status(t.Context())
		feed, ok := status.Subscriptions["feed"]
		require.True(t, ok, "subscription feed disappeared after confirmation")
		require.Equal(t, []string{"feed-m-one"}, feed.Members, "confirmation changed the runtime subscription")
		require.Equal(t, "feed-m-one", feed.Active, "confirmation changed the runtime subscription")
		require.False(t, feed.Pending, "unchanged list must be consumed without leaving pending metadata: %+v", feed)
		require.Empty(t, feed.PendingRevision, "unchanged list must be consumed without leaving pending metadata: %+v", feed)
		require.True(t, feed.PendingSince.IsZero(), "unchanged list must be consumed without leaving pending metadata: %+v", feed)
		require.Empty(t, feed.PendingReason, "unchanged list must be consumed without leaving pending metadata: %+v", feed)
		require.Equal(t, before, d.Config(), "unchanged list must not apply: %+v", feed)
		require.Equal(t, configToken, status.ConfigRevision, "unchanged list must not change revision: %+v", feed)
		require.False(t, status.SavePending, "unchanged list must not schedule a save: %+v", feed)
		require.Empty(t, feed.Error, "unchanged list must not publish a failure: %+v", feed)
	}

	t.Run("unchanged list with canceled request", func(t *testing.T) {
		d := fixture()
		before := d.Config()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		require.NoError(t, d.ApplyPendingSubscription(ctx, "feed", configToken, pendingToken), "unchanged list should be consumed without activation")
		checkConsumed(t, d, before)
		require.ErrorIs(t, d.ApplyPendingSubscription(t.Context(), "feed", configToken, pendingToken), ErrStaleRevision, "used confirmation must be stale")
	})

	t.Run("concurrent confirmation consumes list once", func(t *testing.T) {
		d := fixture()
		before := d.Config()
		ctx := t.Context()
		start := make(chan struct{})
		results := make(chan error, 2)
		for i := 0; i < cap(results); i++ {
			go func() {
				<-start
				results <- d.ApplyPendingSubscription(ctx, "feed", configToken, pendingToken)
			}()
		}
		close(start)
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		accepted, stale := 0, 0
		for i := 0; i < cap(results); i++ {
			select {
			case err := <-results:
				switch {
				case err == nil:
					accepted++
				case errors.Is(err, ErrStaleRevision):
					stale++
				default:
					assert.NoError(t, err, "unexpected confirmation error")
				}
			case <-timer.C:
				require.FailNow(t, "concurrent confirmations did not complete")
			}
		}
		require.Equal(t, 1, accepted, "same revision accepted count")
		require.Equal(t, 1, stale, "same revision stale count")
		checkConsumed(t, d, before)
	})
}

func TestPickSubscriptionRegression(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	const (
		ms   = time.Millisecond
		down = time.Minute
		up   = 2 * time.Minute
	)
	confirmed := func(ok bool, latency, age time.Duration) *health {
		h := &health{}
		h.record(ok, latency, "", now.Add(-age))
		return h
	}
	oldFailure := confirmed(false, 0, 3*down)
	current := confirmed(true, 120*ms, 0)
	fast := confirmed(true, 40*ms, 0)
	unknownSuccess := confirmed(true, ms, 3*up)
	unknownSuccess.recordUnknown("synthetic inconclusive result", now)
	unknownFailure := confirmed(false, 0, 3*down)
	unknownFailure.recordUnknown("synthetic inconclusive result", now)

	auto := compile.SubscriptionChain{Mode: model.SubscriptionAuto, Members: []string{"a", "b", "c"}}
	reversed := compile.SubscriptionChain{Mode: model.SubscriptionAuto, Members: []string{"a", "c", "b"}}
	manual := compile.SubscriptionChain{Mode: model.SubscriptionManual, Members: []string{"a", "b", "c"}, Selected: "b"}
	missing := compile.SubscriptionChain{Mode: model.SubscriptionManual, Members: []string{"a"}, Selected: "missing"}
	ordered := compile.SubscriptionChain{
		Mode: model.SubscriptionManual, Members: []string{"a", "b", "c"}, Selected: "b", ManualOrder: []string{"b", "c", "a"},
	}
	// Configured but disabled backups appear in neither enabled list.
	singleton := compile.SubscriptionChain{
		Mode: model.SubscriptionManual, Members: []string{"a", "b"}, Selected: "b", ManualOrder: []string{"b"},
	}

	for _, tt := range []struct {
		name  string
		chain compile.SubscriptionChain
		cur   string
		hs    map[string]*health
		want  string
	}{
		{"empty blocks", compile.SubscriptionChain{}, "a", map[string]*health{"a": fast}, model.TargetBlock},
		{"leading block stays blocked", compile.SubscriptionChain{Members: []string{model.TargetBlock, "a"}}, "a", map[string]*health{"a": fast}, model.TargetBlock},
		{"manual pins selected despite failure", manual, "a", map[string]*health{"a": fast, "b": oldFailure}, "b"},
		{"invalid manual selection blocks", missing, "a", map[string]*health{"a": fast}, model.TargetBlock},
		{"manual order supersedes member order and latency", ordered, "b", map[string]*health{"a": fast, "b": oldFailure, "c": current}, "c"},
		{"manual singleton pins selected with all backups disabled", singleton, "retired", map[string]*health{"a": fast, "b": oldFailure}, "b"},
		{"manual absent current starts at primary", ordered, "missing", map[string]*health{"a": fast}, "b"},
		{"manual just below down threshold stays", ordered, "b", map[string]*health{"b": confirmed(false, 0, down-1), "c": fast}, "b"},
		{"manual exact down threshold falls back", ordered, "b", map[string]*health{"b": confirmed(false, 0, down), "c": fast}, "c"},
		{"manual just below up threshold stays", ordered, "c", map[string]*health{"b": confirmed(true, 40*ms, up-1), "c": current}, "c"},
		{"manual exact up threshold returns to primary", ordered, "c", map[string]*health{"b": confirmed(true, 200*ms, up), "c": current}, "b"},
		{"manual inconclusive primary does not recover", ordered, "c", map[string]*health{"b": unknownSuccess, "c": current}, "c"},
		{"empty current starts at first member", auto, "", nil, "a"},
		{"removed current starts at first member before comparing", auto, "gone", map[string]*health{"a": current, "b": fast, "gone": fast}, "b"},
		{"nonmember health does not qualify", auto, "a", map[string]*health{"a": current, "gone": fast}, "a"},
		{"healthy active can be the fastest", auto, "a", map[string]*health{"a": fast, "b": current}, "a"},
		{"last healthy candidate can beat earlier candidates", auto, "a", map[string]*health{"a": current, "b": fast, "c": confirmed(true, 20*ms, 0)}, "c"},
		{"equal fastest keeps first by member order", auto, "a", map[string]*health{"a": current, "b": fast, "c": fast}, "b"},
		{"reversing tied members reverses winner", reversed, "a", map[string]*health{"a": oldFailure, "b": fast, "c": fast}, "c"},
		{"tie with healthy current does not flap", auto, "c", map[string]*health{"a": fast, "c": fast}, "c"},
		{"exact latency ratio does not switch", auto, "a", map[string]*health{"a": current, "b": confirmed(true, 60*ms, 0)}, "a"},
		{"just beyond latency ratio switches immediately", auto, "a", map[string]*health{"a": current, "b": confirmed(true, 60*ms-1, 0)}, "b"},
		{"exact absolute margin does not switch", auto, "a", map[string]*health{"a": confirmed(true, 70*ms, 0), "b": confirmed(true, 20*ms, 0)}, "a"},
		{"just beyond absolute margin switches", auto, "a", map[string]*health{"a": confirmed(true, 70*ms+1, 0), "b": confirmed(true, 20*ms, 0)}, "b"},
		{"zero latency is responsive", auto, "a", map[string]*health{"a": current, "b": confirmed(true, 0, 0)}, "b"},
		{"auto just below down threshold stays", auto, "a", map[string]*health{"a": confirmed(false, 0, down-1), "b": fast}, "a"},
		{"auto exact down threshold switches without an up wait", auto, "a", map[string]*health{"a": confirmed(false, 0, down), "b": fast}, "b"},
		{"all down keeps nonfirst current", auto, "b", map[string]*health{"a": oldFailure, "b": oldFailure}, "b"},
		{"unprobed current stays despite responsive peer", auto, "a", map[string]*health{"b": fast}, "a"},
		{"unconfirmed current stays despite responsive peer", auto, "a", map[string]*health{"a": {}, "b": fast}, "a"},
		{"inconclusive after success keeps current", auto, "a", map[string]*health{"a": unknownSuccess, "b": fast}, "a"},
		{"inconclusive after sustained failure keeps current", auto, "a", map[string]*health{"a": unknownFailure, "b": fast}, "a"},
		{"inconclusive faster peer is ineligible", auto, "a", map[string]*health{"a": current, "b": unknownSuccess, "c": fast}, "c"},
		{"only inconclusive backups keeps failed current", auto, "a", map[string]*health{"a": oldFailure, "b": unknownSuccess}, "a"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, pickSubscription(tt.chain, tt.cur, tt.hs, now, down, up), "selected")
		})
	}
}

func TestPickSubscriptionRegressionPreservesInputs(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	members := []string{"slow", "fast", "member-tail"}
	order := []string{"slow", "fast", "order-tail"}
	slow, fast := &health{}, &health{}
	slow.record(true, 200*time.Millisecond, "", now.Add(-time.Hour))
	fast.record(true, 20*time.Millisecond, "", now.Add(-time.Hour))
	slowBefore, fastBefore := *slow, *fast
	hs := map[string]*health{"slow": slow, "fast": fast}

	chain := compile.SubscriptionChain{Mode: model.SubscriptionAuto, Members: members[:2]}
	assert.Equal(t, "fast", pickSubscription(chain, "slow", hs, now, time.Minute, time.Minute), "auto selected")
	chain.Mode, chain.ManualOrder = model.SubscriptionManual, order[:2]
	assert.Equal(t, "slow", pickSubscription(chain, "fast", hs, now, time.Minute, time.Minute), "manual selected")
	assert.Equal(t, []string{"slow", "fast", "member-tail"}, members, "caller-owned members backing array changed")
	assert.Equal(t, []string{"slow", "fast", "order-tail"}, order, "caller-owned order backing array changed")
	assert.Len(t, hs, 2, "caller-owned health map changed")
	assert.Same(t, slow, hs["slow"], "caller-owned slow health pointer changed")
	assert.Same(t, fast, hs["fast"], "caller-owned fast health pointer changed")
	assert.Equal(t, slowBefore, *slow, "caller-owned slow probe record changed")
	assert.Equal(t, fastBefore, *fast, "caller-owned fast probe record changed")
}

func TestSubscriptionConfigBudgetRejectsBeforeActivation(t *testing.T) {
	d := refreshBoundaryDaemon("https://example.invalid/feed")
	before := d.Config()
	next := before.Clone()
	// This saved legacy link provides a pre-engine stop even if the budget check regresses.
	next.Connections[0].Link = "trojan://placeholder@example.invalid:443?synthetic-marker=%zz"
	// Each '<' occupies six bytes in the configuration JSON.
	next.Groups = []model.Group{{Name: strings.Repeat("<", MaxConfigJSONBytes/6+1), Target: model.TargetDirect, Disabled: true}}
	require.NoError(t, next.Validate(), "fixture must pass model validation")
	_, err := compile.ConnectionValidationConfig(next)
	require.Error(t, err, "fixture must stop at compilation if the size check does not reject it")

	d.mu.Lock()
	err = d.applySubscriptionConfigLocked(t.Context(), next, "feed", "periodic", true)
	d.mu.Unlock()
	const want = "invalid subscription revision: the refreshed list would make the configuration exceed 8388608 bytes; use a smaller feed or remove unused configuration and refresh again"
	assert.ErrorIs(t, err, errInvalidRevision)
	assert.EqualError(t, err, want)
	require.Equal(t, before, d.Config(), "oversized apply changed the applied configuration")
	require.False(t, d.Status(t.Context()).SavePending, "oversized apply scheduled a save")
}

// TestDeferredRefreshRebasesUnrelatedUserEdit pins a staged update while an
// unrelated user edit is applied: the same pending revision remains staged,
// the old list stays live until the idle retry, and that retry preserves the
// edit while activating the new list and revision.
func TestDeferredRefreshRebasesUnrelatedUserEdit(t *testing.T) {
	holdMemoryLimit(t)
	var fetches atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_, _ = w.Write([]byte(linkA))
	}))
	t.Cleanup(feed.Close)

	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{
		ID: "feed", Name: "Feed", URL: feed.URL, Mode: model.SubscriptionAuto, AutoUpdate: true, RefreshInterval: 600,
	}}
	cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkB))
	require.NoError(t, d.Apply(t.Context(), cfg))

	client, inbound := net.Pipe()
	defer client.Close()
	defer inbound.Close()
	meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 443)}
	flow := d.stats.RoutedConnection(t.Context(), inbound, meta, nil, tagOutbound{tag: model.TargetDirect})
	closeFlow := sync.OnceFunc(func() { flow.Close() })
	defer closeFlow()

	require.NoError(t, d.RefreshSubscription(t.Context(), "feed"), "deferred refresh failed")
	require.Equal(t, int32(1), fetches.Load(), "provider requests after staging")
	stagedStatus := d.Status(t.Context()).Subscriptions["feed"]
	require.True(t, stagedStatus.Pending, "deferred staging did not publish a clean pending revision")
	require.NotEmpty(t, stagedStatus.PendingRevision)
	require.Empty(t, stagedStatus.Error)
	require.True(t, stagedStatus.LastUpdated.IsZero())
	pendingRevision := stagedStatus.PendingRevision
	staged := d.Config()
	links := membersByLink(t, staged)
	require.Len(t, links, 1, "staging changed the live feed list before activation")
	require.Contains(t, links, linkB, "staging replaced the old live feed link before activation")

	// Edit unrelated configuration while the staged update waits for idle.
	staged.API.NoTokenFrom = []string{"192.0.2.0/24"}
	require.NoError(t, d.Apply(t.Context(), staged), "unrelated user edit failed")
	edited := d.Config()
	editedRevision := edited.Revision
	require.Equal(t, []string{"192.0.2.0/24"}, edited.API.NoTokenFrom, "unrelated user edit was not applied")
	links = membersByLink(t, edited)
	require.Len(t, links, 1, "unrelated edit changed the live feed list")
	require.Contains(t, links, linkB, "unrelated edit dropped the old live feed link")
	editedStatus := d.Status(t.Context()).Subscriptions["feed"]
	require.True(t, editedStatus.Pending, "unrelated edit changed pending status or applied the staged list")
	require.Equal(t, pendingRevision, editedStatus.PendingRevision)
	require.Empty(t, editedStatus.Error)
	require.True(t, editedStatus.LastUpdated.IsZero())

	closeFlow()
	d.subscriptionTick(t.Context())
	require.Equal(t, int32(1), fetches.Load(), "provider requests after idle retry")
	applied := d.Config()
	require.Equal(t, []string{"192.0.2.0/24"}, applied.API.NoTokenFrom, "idle retry lost the unrelated user edit")
	links = membersByLink(t, applied)
	require.Len(t, links, 1, "idle retry did not replace the feed list with one member")
	require.Contains(t, links, linkA, "idle retry did not apply the staged feed link")
	require.NotEmpty(t, applied.Revision, "idle retry did not publish a new revision")
	require.NotEqual(t, editedRevision, applied.Revision, "idle retry did not publish a new revision")
	status := d.Status(t.Context())
	require.Equal(t, applied.Revision, status.ConfigRevision, "status and config revisions disagree after idle retry")
	feedStatus := status.Subscriptions["feed"]
	require.False(t, feedStatus.Pending, "idle retry did not finish the staged update cleanly")
	require.Empty(t, feedStatus.PendingRevision)
	require.Empty(t, feedStatus.Error)
	require.False(t, feedStatus.LastUpdated.IsZero())
}

// The split-network and off-client cases characterize current reference
// detection only, not traffic handling or refresh policy.
func TestSubscriptionInUseReferences(t *testing.T) {
	const feed, other = "feed", "feed-backup"
	tests := []struct {
		name string
		cfg  model.Config
		want bool
	}{
		{
			name: "no references",
		},
		{
			name: "enabled group after nonmatching and disabled groups",
			cfg: model.Config{Groups: []model.Group{
				{Target: other}, {Disabled: true, Target: feed}, {Target: feed},
			}},
			want: true,
		},
		{
			name: "disabled group only",
			cfg:  model.Config{Groups: []model.Group{{Disabled: true, Target: feed}}},
		},
		{
			name: "network after nonmatching network",
			cfg: model.Config{Networks: []model.Network{
				{Mode: model.ModeFull, Target: other}, {Mode: model.ModeFull, Target: feed},
			}},
			want: true,
		},
		{
			name: "split network still counts its configured target",
			cfg:  model.Config{Networks: []model.Network{{Mode: model.ModeSplit, Target: feed}}},
			want: true,
		},
		{
			name: "client after nonmatching client",
			cfg: model.Config{Clients: []model.Client{
				{Mode: model.ModeFull, Target: other}, {Mode: model.ModeFull, Target: feed},
			}},
			want: true,
		},
		{
			name: "off client still counts its configured target",
			cfg:  model.Config{Clients: []model.Client{{Mode: model.ModeOff, Target: feed}}},
			want: true,
		},
		{
			name: "DNS routes through subscription",
			cfg:  model.Config{DNS: model.DNS{Route: "connection", Connection: feed}},
			want: true,
		},
		// Defensive case: validation rejects dns.connection with a direct route.
		{
			name: "direct DNS ignores stored target",
			cfg:  model.Config{DNS: model.DNS{Route: "direct", Connection: feed}},
		},
		{
			name: "connection DNS targets another feed",
			cfg:  model.Config{DNS: model.DNS{Route: "connection", Connection: other}},
		},
		{
			name: "membership and unrelated targets do not count",
			cfg: model.Config{
				Subscriptions: []model.Subscription{{ID: feed}, {ID: other}},
				Connections:   []model.Connection{{ID: "feed-member", Subscription: feed}},
				Groups:        []model.Group{{Target: other}},
				Networks:      []model.Network{{Mode: model.ModeFull, Target: other}},
				Clients:       []model.Client{{Mode: model.ModeFull, Target: other}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &Daemon{cfg: &tt.cfg}
			d.mu.Lock()
			defer d.mu.Unlock()
			assert.Equal(t, tt.want, d.subscriptionInUseLocked(feed), "subscription in use")
		})
	}
}

func TestSubscriptionRefreshAdmission(t *testing.T) {
	const invalidURL = "unsupported://synthetic.invalid/opaque-marker"
	for _, tt := range []struct {
		name, id, want        string
		noConfig, closed      bool
		disabled, wantFailure bool
	}{
		{name: "not started", id: "feed", noConfig: true, want: "daemon is not running"},
		{name: "closed before disabled", id: "feed", closed: true, disabled: true, want: "daemon is not running"},
		{name: "unknown feed", id: "absent", want: `unknown subscription "absent"`},
		{name: "disabled feed", id: "feed", disabled: true, want: `subscription "feed" is disabled`},
		{name: "bad URL", id: "feed", wantFailure: true, want: "subscription URL must be http:// or https://"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := refreshBoundaryDaemon(invalidURL)
			d.closed, d.cfg.Subscriptions[0].Disabled = tt.closed, tt.disabled
			if tt.noConfig {
				d.cfg = nil
			}
			start := time.Now()
			err := d.RefreshSubscription(t.Context(), tt.id)
			require.EqualError(t, err, tt.want)
			if !tt.wantFailure {
				require.Empty(t, d.subscriptions.subs, "admission rejection published feed state")
				require.Empty(t, d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries, "admission rejection published a refresh failure")
				return
			}
			info := d.Status(t.Context()).Subscriptions["feed"]
			st := d.subscriptions.subs["feed"]
			require.Equal(t, tt.want, info.Error, "bad URL did not publish only the safe failure: %+v", info)
			require.False(t, info.LastCheck.Before(start), "bad URL did not publish only the safe failure: %+v", info)
			require.True(t, info.LastUpdated.IsZero(), "bad URL did not publish only the safe failure: %+v", info)
			require.False(t, info.Pending, "bad URL did not publish only the safe failure: %+v", info)
			require.Equal(t, 1, st.failures, "bad URL must release the fetch slot and back off its next fetch")
			require.False(t, st.nextRetry.Before(info.LastCheck.Add(30*time.Second)), "bad URL must release the fetch slot and back off its next fetch")
			require.Nil(t, st.cancelFetch, "bad URL must release the fetch slot and back off its next fetch")
			assertRefreshBoundaryAudit(t, d, "Subscription refresh failed", tt.want)
		})
	}
}

func TestSubscriptionRefreshCancellation(t *testing.T) {
	const wait = 2 * time.Second
	for _, action := range []string{"request canceled", "source replaced", "daemon closed"} {
		t.Run(action, func(t *testing.T) {
			// TEST-NET-2 is a numeric literal denied before DNS or the dialer,
			// even if a mutant erroneously continues into HTTP transport.
			d := refreshBoundaryDaemon("https://198.51.100.15/synthetic")
			lastUpdated := time.Unix(100, 0)
			st := d.subStateLocked("feed")
			st.lastUpdated = lastUpdated
			st.pending = &pendingSubscriptionUpdate{revision: "operator-token", since: lastUpdated.Add(time.Second), reason: "periodic"}
			parent, cancel := context.WithCancel(t.Context())
			entered, resume := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			ctx := refreshBoundaryContext{Context: parent, atDeadline: sync.OnceFunc(func() {
				close(entered)
				<-resume
			})}
			done := make(chan struct{})
			var competingDone chan struct{}
			t.Cleanup(func() {
				cancel()
				release()
				timer := time.NewTimer(wait)
				defer timer.Stop()
				for _, refreshDone := range []chan struct{}{done, competingDone} {
					if refreshDone == nil {
						continue
					}
					select {
					case <-refreshDone:
					case <-timer.C:
						assert.Fail(t, "refresh workers did not finish during cleanup")
						return
					}
				}
			})
			var err error
			go func() {
				defer close(done)
				err = d.RefreshSubscription(ctx, "feed")
			}()
			select {
			case <-entered:
			case <-done:
				require.FailNowf(t, "refresh returned before preparing fetch context", "%v", err)
			case <-time.After(wait):
				require.FailNow(t, "refresh did not reach the fetch barrier")
			}
			competingDone = make(chan struct{})
			var competingErr error
			go func() {
				defer close(competingDone)
				competingErr = d.RefreshSubscription(parent, "feed")
			}()
			select {
			case <-competingDone:
				require.EqualError(t, competingErr, `subscription "feed" is already refreshing`)
			case <-time.After(wait):
				require.FailNow(t, "concurrent refresh blocked while the first refresh was paused")
			}
			require.True(t, d.mu.TryLock(), "daemon lock is not available after the competing refresh returned")
			sourceCanceled := false
			switch action {
			case "source replaced":
				originalCancel := st.cancelFetch
				st.cancelFetch = func() {
					sourceCanceled = true
					originalCancel()
				}
				// Replace and then restore the URL, leaving the old state stale
				// even though its URL and settings again match.
				previous := d.cfg
				replacement := previous.Clone()
				replacement.Subscriptions[0].URL += "/replaced"
				d.cfg = replacement
				d.syncSubscriptionSourcesLocked(previous, replacement)
				d.cfg = previous
				d.syncSubscriptionSourcesLocked(replacement, previous)
			case "daemon closed":
				d.closed = true
				cancel()
			default:
				cancel()
			}
			d.mu.Unlock()
			release()
			select {
			case <-done:
			case <-time.After(wait):
				require.FailNow(t, "refresh did not finish after releasing the fetch barrier")
			}
			require.True(t, d.mu.TryLock(), "refresh returned without releasing the daemon lock")
			d.mu.Unlock()
			info := d.Status(t.Context()).Subscriptions["feed"]
			switch action {
			case "request canceled":
				const want = "subscription download canceled"
				require.EqualError(t, err, want, "status = %+v", info)
				require.Equal(t, want, info.Error, "status = %+v", info)
				require.False(t, info.LastCheck.IsZero(), "status = %+v", info)
				require.True(t, info.Pending, "request cancellation disturbed pending/live status or left a fetch in progress: %+v", info)
				require.Equal(t, "operator-token", info.PendingRevision, "request cancellation disturbed pending/live status or left a fetch in progress: %+v", info)
				require.Equal(t, lastUpdated, info.LastUpdated, "request cancellation disturbed pending/live status or left a fetch in progress: %+v", info)
				require.Nil(t, st.cancelFetch, "request cancellation disturbed pending/live status or left a fetch in progress: %+v", info)
				assertRefreshBoundaryAudit(t, d, "Subscription refresh failed", want)
			default:
				require.ErrorIs(t, err, ErrStaleRevision, "stale result displaced current status: status=%+v", info)
				require.True(t, info.LastCheck.IsZero(), "stale result displaced current status: status=%+v", info)
				require.Empty(t, info.Error, "stale result displaced current status: status=%+v", info)
				if action == "source replaced" {
					require.True(t, sourceCanceled, "replaced source was not canceled and discarded: status=%+v", info)
					require.False(t, info.Pending, "replaced source was not canceled and discarded: status=%+v", info)
					require.True(t, info.LastUpdated.IsZero(), "replaced source was not canceled and discarded: status=%+v", info)
				}
				require.Empty(t, d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries, "stale refresh was audited as a download failure")
			}
			require.Equal(t, []string{"feed-m-a", "feed-m-b"}, d.Config().SubscriptionMembers("feed"), "canceled refresh changed the live list")
		})
	}
}

// Pause before the HTTP request is constructed, while the real fetch owns the
// in-flight slot and the daemon lock must remain free for another operation.
type refreshBoundaryContext struct {
	context.Context
	atDeadline func()
}

func (c refreshBoundaryContext) Deadline() (time.Time, bool) {
	c.atDeadline()
	return c.Context.Deadline()
}

func TestSubscriptionRefreshFeedBoundaries(t *testing.T) {
	d := refreshBoundaryDaemon("https://example.invalid/feed")
	servers, err := subscription.Parse([]byte("provider notice\n" + linkA + "\nunsupported://synthetic\n" + linkA))
	require.NoError(t, err, "mixed feed did not retain only the supported profile")
	require.Len(t, servers, 1, "mixed feed did not retain only the supported profile: %+v", servers)
	require.Equal(t, "A", servers[0].Name, "mixed feed did not retain only the supported profile: %+v", servers)
	require.Equal(t, linkA, servers[0].Link, "mixed feed did not retain only the supported profile: %+v", servers)
	next, changed := members.Refresh(d.cfg, "feed", servers)
	require.True(t, changed, "partial feed should stage the removal of its unreadable member")
	require.Equal(t, []string{"feed-m-a"}, next.SubscriptionMembers("feed"), "partial feed should stage the removal of its unreadable member")
	require.Equal(t, []string{"feed-m-a", "feed-m-b"}, d.Config().SubscriptionMembers("feed"), "staging mutated the last-known-good live list")
	parsed, err := subscription.Parse([]byte("unsupported://synthetic"))
	require.Error(t, err, "unreadable feed must be rejected without exposing raw input")
	require.Empty(t, parsed, "unreadable feed must be rejected without exposing raw input")
	require.NotContains(t, err.Error(), "synthetic", "unreadable feed must be rejected without exposing raw input")
}

func TestSubscriptionRefreshCompileRejection(t *testing.T) {
	d := refreshBoundaryDaemon("https://example.invalid/feed")
	// Saved legacy links can pass model validation but fail compilation.
	// Use a synthetic legacy link outside the feed to force that boundary
	// before any engine call, independently of the parser's accepted subset.
	d.cfg.Connections[0].Link = "trojan://placeholder@example.invalid:443?synthetic-marker=%zz"
	require.NoError(t, d.cfg.Validate(), "legacy fixture must reach compilation")
	st := d.subStateLocked("feed")
	since, updated := time.Unix(200, 0), time.Unix(100, 0)
	st.pending = &pendingSubscriptionUpdate{
		servers: parseServers(t, linkA), since: since, reason: "periodic", revision: "operator-token",
	}
	st.lastUpdated = updated
	st.nextApplyRetry = time.Now().Add(time.Hour)

	before := d.Status(t.Context()).Subscriptions["feed"]
	d.mu.Lock()
	deferred := d.applyPendingLocked(t.Context(), "feed", false)
	d.mu.Unlock()
	require.NoError(t, deferred, "automatic activation should honor apply backoff")
	require.ErrorIs(t, d.ApplyPendingSubscription(t.Context(), "feed", "config-v1", "stale-token"), ErrStaleRevision, "old token must not authorize activation")
	current := d.Status(t.Context()).Subscriptions["feed"]
	require.True(t, current.Pending, "automatic backoff or stale authorization lost the current staging: %+v", current)
	require.Equal(t, "operator-token", current.PendingRevision, "automatic backoff or stale authorization lost the current staging: %+v", current)
	require.Equal(t, since, current.PendingSince, "automatic backoff or stale authorization lost the current staging: %+v", current)
	require.Equal(t, updated, current.LastUpdated, "automatic backoff or stale authorization lost the current staging: %+v", current)
	require.Equal(t, before.Error, current.Error, "automatic backoff or stale authorization lost the current staging: %+v", current)
	err := d.ApplyPendingSubscription(t.Context(), "feed", "config-v1", "operator-token")
	const want = "invalid subscription revision: the refreshed server list does not compile"
	require.ErrorIs(t, err, errInvalidRevision, "compile rejection must return a generic diagnostic")
	require.EqualError(t, err, want, "compile rejection must return a generic diagnostic")
	info := d.Status(t.Context()).Subscriptions["feed"]
	require.Equal(t, want, info.Error, "compile rejection must preserve live service and publish a safe diagnostic: %+v", info)
	require.False(t, info.Pending, "compile rejection must preserve live service and publish a safe diagnostic: %+v", info)
	require.Empty(t, info.PendingRevision, "compile rejection must preserve live service and publish a safe diagnostic: %+v", info)
	require.Equal(t, updated, info.LastUpdated, "compile rejection must preserve live service and publish a safe diagnostic: %+v", info)
	require.Equal(t, []string{"feed-m-a", "feed-m-b"}, info.Members, "compile rejection must preserve live service and publish a safe diagnostic: %+v", info)
	cfg := d.Config()
	require.Equal(t, "config-v1", cfg.Revision, "compile rejection changed the applied configuration")
	require.Equal(t, []string{"feed-m-a", "feed-m-b"}, cfg.SubscriptionMembers("feed"), "compile rejection changed the applied configuration")
	assertRefreshBoundaryAudit(t, d, "Subscription update rejected", want)
}

func refreshBoundaryDaemon(url string) *Daemon {
	cfg := stageConfig()
	cfg.Revision = "config-v1"
	cfg.Subscriptions[0].URL = url
	cfg.Connections = append(cfg.Connections,
		model.Connection{ID: "feed-m-a", Name: "A", Type: model.ConnLink, Link: linkA, Subscription: "feed"},
		model.Connection{ID: "feed-m-b", Name: "B", Type: model.ConnLink, Link: linkB, Subscription: "feed"},
	)
	return &Daemon{
		cfg: cfg,
		subscriptions: subscriptionRuntime{
			subs:      make(map[string]*subState),
			subChains: []compile.SubscriptionChain{{ID: "feed", Members: []string{"feed-m-a", "feed-m-b"}}},
		},
		journals: journal.Set{journal.Audit: journal.New(journal.Options{})},
	}
}

func assertRefreshBoundaryAudit(t *testing.T, d *Daemon, action, details string) {
	t.Helper()
	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	require.Len(t, entries, 1, "expected one safe subscription audit entry, got %+v", entries)
	require.Equal(t, "subscription", entries[0].Actor, "expected one safe subscription audit entry, got %+v", entries)
	require.Equal(t, "feed", entries[0].Target, "expected one safe subscription audit entry, got %+v", entries)
	require.Equal(t, action, entries[0].Action, "expected one safe subscription audit entry, got %+v", entries)
	require.Equal(t, "error", entries[0].Result, "expected one safe subscription audit entry, got %+v", entries)
	require.Equal(t, details, entries[0].Details, "expected one safe subscription audit entry, got %+v", entries)
}

func TestSubscriptionStatusNextCheck(t *testing.T) {
	const id = "synthetic-feed"
	started := time.Date(2026, 1, 2, 9, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name     string
		state    *subState
		wantNext string
	}{
		{name: "before_first_check", wantNext: "2026-01-02T09:15:00Z"},
		{
			name: "after_a_check",
			state: &subState{
				lastCheck:   time.Date(2026, 1, 2, 9, 20, 0, 0, time.UTC),
				lastUpdated: time.Date(2026, 1, 2, 9, 9, 0, 0, time.UTC),
			},
			wantNext: "2026-01-02T09:35:00Z",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := Daemon{
				cfg: &model.Config{Subscriptions: []model.Subscription{
					{ID: id, AutoUpdate: true, RefreshInterval: 900},
				}},
				started:       started,
				subscriptions: subscriptionRuntime{subChains: []compile.SubscriptionChain{{ID: id, Members: []string{"synthetic-member"}}}},
			}
			if tt.state != nil {
				d.subscriptions.subs = map[string]*subState{id: tt.state}
			}
			d.mu.Lock()
			got, ok := d.subscriptionInfoLocked()[id]
			d.mu.Unlock()
			require.True(t, ok, "configured subscription is missing from status")
			if tt.state == nil {
				assert.True(t, got.LastCheck.IsZero(), "LastCheck = %s, want zero before the first check", got.LastCheck)
			}
			assert.Equal(t, tt.wantNext, got.NextCheck.Format(time.RFC3339), "NextCheck")
		})
	}
}

func subscriptionTickFixture(t *testing.T, ids ...string) *Daemon {
	dir := t.TempDir()
	d := New(Options{ConfigPath: filepath.Join(dir, "config.yaml"), RuleSetDir: dir, ARPPath: filepath.Join(dir, "arp")})
	d.cfg = &model.Config{Failover: model.Failover{DownAfter: 30}}
	for _, id := range ids {
		// The production fetcher rejects this scheme before creating a client
		// or reaching DNS or a transport, including on unexpected attempts.
		d.cfg.Subscriptions = append(d.cfg.Subscriptions, model.Subscription{
			ID: id, URL: "offline://fixture", Mode: model.SubscriptionAuto, RefreshInterval: 3600,
		})
		d.subscriptions.subs[id] = &subState{}
	}
	return d
}

func requireSubscriptionTickAudit(t *testing.T, d *Daemon, want ...string) {
	t.Helper()
	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	var got []string
	for _, e := range slices.Backward(entries) {
		got = append(got, e.Actor+"/"+e.Target+"/"+e.Result)
	}
	if len(want) == 0 {
		assert.Empty(t, got, "tick audit (oldest first)")
		return
	}
	assert.Equal(t, want, got, "tick audit (oldest first)")
}

func TestSubscriptionTickEligibility(t *testing.T) {
	for _, tt := range []struct {
		name        string
		hasMember   bool
		edit        func(*Daemon, *model.Subscription, *subState, time.Time)
		wantAttempt bool
	}{
		{name: "initial list without autoupdate", wantAttempt: true},
		{name: "disabled feed", edit: func(_ *Daemon, s *model.Subscription, _ *subState, _ time.Time) {
			s.Disabled = true
		}},
		{name: "in-flight initial list", edit: func(_ *Daemon, _ *model.Subscription, st *subState, _ time.Time) {
			st.cancelFetch = func() {}
		}},
		{name: "fetch retry is still in backoff", edit: func(_ *Daemon, _ *model.Subscription, st *subState, now time.Time) {
			st.nextRetry = now.Add(time.Nanosecond)
		}},
		{name: "fetch retry at its deadline", wantAttempt: true, edit: func(_ *Daemon, _ *model.Subscription, st *subState, now time.Time) {
			st.nextRetry = now
		}},
		{name: "only disabled members still count as initialized", hasMember: true, edit: func(d *Daemon, _ *model.Subscription, _ *subState, _ time.Time) {
			d.cfg.Connections[0].Disabled = true
		}},
		{name: "staged initial list without autoupdate", edit: func(_ *Daemon, _ *model.Subscription, st *subState, now time.Time) {
			st.pending, st.nextApplyRetry = &pendingSubscriptionUpdate{}, now.Add(time.Hour)
		}},
		{name: "periodic refresh despite apply backoff", wantAttempt: true, edit: func(_ *Daemon, s *model.Subscription, st *subState, now time.Time) {
			s.AutoUpdate = true
			st.pending, st.nextApplyRetry = &pendingSubscriptionUpdate{}, now.Add(time.Hour)
		}},
		{name: "first periodic check", hasMember: true, wantAttempt: true, edit: func(_ *Daemon, s *model.Subscription, _ *subState, _ time.Time) {
			s.AutoUpdate = true
		}},
		{name: "before periodic deadline", hasMember: true, edit: func(_ *Daemon, s *model.Subscription, st *subState, now time.Time) {
			s.AutoUpdate, st.lastCheck = true, now.Add(-time.Hour+time.Nanosecond)
		}},
		{name: "at periodic deadline", hasMember: true, wantAttempt: true, edit: func(_ *Daemon, s *model.Subscription, st *subState, now time.Time) {
			s.AutoUpdate, st.lastCheck = true, now.Add(-time.Hour)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := subscriptionTickFixture(t, "feed")
				if tt.hasMember {
					d.cfg.Connections = []model.Connection{{ID: "member", Subscription: "feed"}}
				}
				if tt.edit != nil {
					tt.edit(d, &d.cfg.Subscriptions[0], d.subscriptions.subs["feed"], time.Now())
				}
				d.subscriptionTick(t.Context())
				if tt.wantAttempt {
					requireSubscriptionTickAudit(t, d, "subscription/feed/error")
				} else {
					requireSubscriptionTickAudit(t, d)
				}
			})
		})
	}
}

func TestSubscriptionTickStoredTargetCooldown(t *testing.T) {
	for _, tt := range []struct {
		name     string
		client   bool
		network  bool
		noAuto   bool
		oneUp    bool
		wantsRun bool
	}{
		{name: "only a stored off-client target", client: true, wantsRun: true},
		{name: "only a stored split-network target", network: true, wantsRun: true},
		{name: "no configured target"},
		{name: "autoupdate disabled", client: true, noAuto: true},
		{name: "one member healthy", network: true, oneUp: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := subscriptionTickFixture(t, "feed")
				d.cfg.Subscriptions[0].AutoUpdate = !tt.noAuto
				d.cfg.Connections = []model.Connection{
					{ID: "first", Subscription: "feed"}, {ID: "second", Subscription: "feed"},
				}
				if tt.client {
					d.cfg.Clients = []model.Client{{Mode: model.ModeOff, Target: "feed"}}
				}
				if tt.network {
					d.cfg.Networks = []model.Network{{Mode: model.ModeSplit, Target: "feed"}}
				}
				now := time.Now()
				d.subscriptions.subs["feed"].lastCheck = now
				d.failover.health["first"] = &health{known: true, since: now.Add(-30 * time.Second)}
				d.failover.health["second"] = &health{known: true, since: now.Add(-30*time.Second + time.Nanosecond), ok: tt.oneUp}
				d.subscriptionTick(t.Context()) // Just short of sustained failure.
				requireSubscriptionTickAudit(t, d)
				time.Sleep(time.Nanosecond)
				d.subscriptionTick(t.Context())
				if !tt.wantsRun {
					requireSubscriptionTickAudit(t, d)
					return
				}
				const failed = "subscription/feed/error"
				requireSubscriptionTickAudit(t, d, failed)
				// The first failed attempt's retry delay (30s) has expired by
				// now, but it does not shorten the one-minute health cooldown.
				time.Sleep(time.Minute - time.Nanosecond)
				d.subscriptionTick(t.Context())
				requireSubscriptionTickAudit(t, d, failed)
				time.Sleep(time.Nanosecond)
				d.subscriptionTick(t.Context())
				requireSubscriptionTickAudit(t, d, failed, failed)
			})
		})
	}
	t.Run("periodic schedule takes precedence over health cooldown", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d := subscriptionTickFixture(t, "feed")
			d.cfg.Subscriptions[0].AutoUpdate = true
			d.cfg.Clients = []model.Client{{Mode: model.ModeOff, Target: "feed"}}
			d.cfg.Connections = []model.Connection{{ID: "member", Subscription: "feed"}}
			now := time.Now()
			d.subscriptions.subs["feed"].lastCheck = now.Add(-time.Hour)
			d.failover.health["member"] = &health{known: true, since: now.Add(-time.Minute)}
			d.subscriptionTick(t.Context())
			const failed = "subscription/feed/error"
			requireSubscriptionTickAudit(t, d, failed)
			// Periodic refresh was due as well as health refresh, but it does
			// not reserve the health cooldown. Only fetch backoff applies.
			time.Sleep(30 * time.Second)
			d.subscriptionTick(t.Context())
			requireSubscriptionTickAudit(t, d, failed, failed)
		})
	})
}

func TestSubscriptionTickOrder(t *testing.T) {
	d := subscriptionTickFixture(t, "zulu", "staged", "alpha")
	retired := filepath.Join(d.opt.RuleSetDir, compile.FullClientRuleSetFilename("removed"))
	require.NoError(t, os.WriteFile(retired, []byte("{}"), 0o600))
	d.apply.retiredTags = map[string]bool{"removed": true}
	d.apply.unsaved = d.cfg
	d.saveConfig = func(path string, cfg *model.Config) error {
		if d.mu.TryLock() {
			d.mu.Unlock()
			assert.Fail(t, "persistence retry ran without the daemon lock")
		}
		_, err := os.Stat(retired)
		assert.NoError(t, err, "retirement ran before persistence retry")
		requireSubscriptionTickAudit(t, d)
		return os.WriteFile(path, []byte(cfg.Subscriptions[0].ID), 0o600)
	}
	// This deliberately invalid configuration guarantees rejection of the
	// changed staged list before activation can touch any runtime resources.
	d.cfg.Subscriptions[1].AutoUpdate = true
	d.subscriptions.subs["staged"].pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA), reason: "periodic"}
	d.subscriptionTick(t.Context())
	_, err := os.Stat(retired)
	assert.ErrorIs(t, err, os.ErrNotExist, "retired rule file was not removed")
	got, err := os.ReadFile(d.opt.ConfigPath)
	if assert.NoError(t, err, "deferred persistence did not complete") {
		assert.Equal(t, "zulu", string(got), "deferred persistence did not complete")
	}
	// The staged revision is rejected before downloads begin. Its new fetch
	// backoff keeps it out of the due batch; remaining feeds keep config order.
	requireSubscriptionTickAudit(t, d, "system/config/ok", "subscription/staged/error", "subscription/zulu/error", "subscription/alpha/error")
}

func TestSubscriptionTickInactive(t *testing.T) {
	for _, state := range []string{"canceled", "unconfigured", "startup blocked", "closed"} {
		t.Run(state, func(t *testing.T) {
			d := subscriptionTickFixture(t, "feed")
			d.apply.unsaved = d.cfg
			d.saveConfig = func(string, *model.Config) error {
				assert.Fail(t, "inactive tick retried persistence")
				return errors.New("unexpected save")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch state {
			case "canceled":
				cancel()
			case "unconfigured":
				d.cfg = nil
			case "startup blocked":
				d.apply.startupBlocked = make(chan struct{})
			case "closed":
				d.closed = true
			}
			d.subscriptionTick(ctx)
			requireSubscriptionTickAudit(t, d)
			require.True(t, d.mu.TryLock(), "inactive tick left the daemon locked")
			d.mu.Unlock()
		})
	}
}

// refreshEnteredContext signals when refresh creates its cancellable child,
// so the test can wait for the first refresh without timing guesses.
type refreshEnteredContext struct {
	context.Context
	once    sync.Once
	entered chan struct{}
}

func (c *refreshEnteredContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.entered) })
	return c.Context.Done()
}

func TestSubscriptionTickCancellation(t *testing.T) {
	d := subscriptionTickFixture(t, "first", "later")
	d.cfg.Subscriptions[0].SendHWID = true
	// A malformed private HWID file lets the first refresh reach the storage
	// boundary and fail without generating or reading any real identity.
	require.NoError(t, os.WriteFile(d.opt.ConfigPath+".installation-secret", []byte("fixture"), 0o600))
	parent, cancel := context.WithCancel(t.Context())
	ctx := &refreshEnteredContext{Context: parent, entered: make(chan struct{})}
	d.subscriptions.installationSecretMu.Lock()
	release := sync.OnceFunc(d.subscriptions.installationSecretMu.Unlock)
	done := make(chan struct{})
	var lockAvailable chan struct{}
	// Unblock and join both workers before TempDir cleanup, even when an
	// earlier assertion exits the test. The normal path shares this join.
	finish := sync.OnceValue(func() bool {
		cancel()
		release()
		tickDone, probeDone := done, lockAvailable
		limit := time.NewTimer(2 * time.Second)
		defer limit.Stop()
		for tickDone != nil || probeDone != nil {
			select {
			case <-tickDone:
				tickDone = nil
			case <-probeDone:
				probeDone = nil
			case <-limit.C:
				assert.Failf(t, "timed out joining subscription tick workers", "tick pending: %t, lock probe pending: %t", tickDone != nil, probeDone != nil)
				return false
			}
		}
		return true
	})
	defer finish()
	go func() {
		defer close(done)
		d.subscriptionTick(ctx)
	}()
	await := func(ch <-chan struct{}, event string) bool {
		t.Helper()
		select {
		case <-ch:
			return true
		case <-time.After(2 * time.Second):
			assert.Failf(t, "timed out waiting", "waiting for %s", event)
			return false
		}
	}
	if !await(ctx.entered, "first scheduled refresh") {
		return
	}
	lockAvailable = make(chan struct{})
	go func() {
		d.mu.Lock()
		d.mu.Unlock() //nolint:staticcheck // SA2001: intentional lock acquisition probe verifying d.mu is not held during stalled refresh
		close(lockAvailable)
	}()
	if !await(lockAvailable, "daemon lock during a stalled refresh") {
		return
	}
	requireSubscriptionTickAudit(t, d)
	if finish() {
		requireSubscriptionTickAudit(t, d, "subscription/first/error")
		d.subscriptionTick(t.Context())
		requireSubscriptionTickAudit(t, d, "subscription/first/error", "subscription/later/error")
	}
}
