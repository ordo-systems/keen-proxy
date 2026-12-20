package daemon

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSourceChangeDiscardsInFlightFetch(t *testing.T) {
	holdMemoryLimit(t)
	started, resume := make(chan struct{}, 1), make(chan struct{}, 1)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-resume
		_, _ = w.Write([]byte(linkA))
	}))
	t.Cleanup(feed.Close)
	defer close(resume)

	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: feed.URL}}
	require.NoError(t, d.Apply(t.Context(), cfg))
	result := make(chan error, 1)
	go func() { result <- d.RefreshSubscription(t.Context(), "feed") }()
	select {
	case <-started:
	case err := <-result:
		require.FailNowf(t, "fetch ended before contacting the provider", "%v", err)
	case <-time.After(3 * time.Second):
		require.FailNow(t, "fetch did not contact the provider")
	}
	// Change away and back: URL comparison alone would accept the old fetch.
	for _, url := range []string{"https://new.example/sub", feed.URL} {
		next := d.Config()
		next.Subscriptions[0].URL = url
		require.NoError(t, d.Apply(t.Context(), next))
	}
	resume <- struct{}{}
	require.ErrorIs(t, <-result, ErrStaleRevision, "old source refresh must fail as stale")
	require.Empty(t, d.Config().SubscriptionMembers("feed"), "a fetch from a previous source generation installed members")
	require.Nil(t, d.subscriptions.subs["feed"], "an old response repopulated refresh state")
}

// A successful fetch that confirms the live list clears a superseded staged
// revision, so a withdrawn update cannot apply on a later idle tick.
func TestUnchangedFetchClearsSupersededPending(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(linkA + "\n" + linkB))
	}))
	t.Cleanup(feed.Close)
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := stageConfig()
	cfg.Subscriptions[0].URL = feed.URL
	cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	d.cfg = cfg
	st := d.subStateLocked("feed")
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA), since: time.Now(), reason: "periodic", revision: "withdrawn"}
	require.NoError(t, d.refreshSubscription(context.Background(), "feed", "periodic"))
	require.Nil(t, st.pending, "a fetch confirming the live list must clear the superseded pending update")
}

// A PUT whose base revision predates a background rotation is rejected, while
// the current revision and legacy revision-less writes still apply.
func TestStaleConfigRevisionRejected(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	require.NoError(t, d.Apply(t.Context(), cfg))
	stale := d.Config()
	stale.Revision += "-stale"
	require.ErrorIs(t, d.Apply(t.Context(), stale), ErrStaleConfig, "stale draft must be a conflict")
	assert.Equal(t, cfg.Revision, d.Config().Revision, "rejected draft changed the revision")

	current := d.Config()
	require.NoError(t, d.Apply(t.Context(), current), "current revision must apply")
	got := d.Config().Revision
	require.NotEmpty(t, got, "GET and the committed PUT must share the new revision")
	require.NotEqual(t, cfg.Revision, got, "GET and the committed PUT must share the new revision")
	require.Equal(t, current.Revision, got, "GET and the committed PUT must share the new revision")

	legacy := d.Config()
	legacy.Revision = ""
	require.NoError(t, d.Apply(t.Context(), legacy), "revision-less write must stay allowed")
}

// An applied configuration whose YAML write failed stays live, is reported as
// unsaved, and is persisted by a later retry without reinstalling the firewall.
func TestAppliedButUnsavedRetriesPersistence(t *testing.T) {
	holdMemoryLimit(t)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	// Block the write: the config path is a directory.
	require.NoError(t, os.Mkdir(cfgPath, 0o700))
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, cfgPath, runner)
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: "https://provider.example/sub", Mode: model.SubscriptionAuto}}
	cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkB))
	cfg.Revision = d.nextRevisionLocked()
	d.cfg = cfg
	oldMember := cfg.SubscriptionMembers("feed")[0]
	st := d.subStateLocked("feed")
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA), reason: "manual", revision: "pending"}
	stale := d.Config()
	require.ErrorIs(t, d.ApplyPendingSubscription(t.Context(), "feed", stale.Revision, "pending"), ErrConfigNotSaved, "YAML write failure must surface after committing the update")
	applied := d.Config()
	require.NotEmpty(t, applied.Revision, "the unsaved runtime configuration still carries the old revision")
	require.NotEqual(t, stale.Revision, applied.Revision, "the unsaved runtime configuration still carries the old revision")
	require.Equal(t, applied.Revision, d.live.Load().Revision, "the unsaved runtime configuration still carries the old revision")
	require.Nil(t, st.pending, "the applied list was not recorded as live")
	require.False(t, st.lastUpdated.IsZero(), "the applied list was not recorded as live")
	require.True(t, d.apply.retiredTags[oldMember], "the applied list was not recorded as live")
	require.ErrorIs(t, d.Apply(t.Context(), stale), ErrStaleConfig, "draft loaded before an unsaved rotation was accepted")
	assert.True(t, d.Status(t.Context()).SavePending, "status must report the pending save")

	applies := runner.applyCalls
	d.subscriptionTick(t.Context())
	assert.True(t, d.Status(t.Context()).SavePending, "failed retry cleared the pending save")

	// Unblock the path; the next tick should only persist the live configuration.
	require.NoError(t, os.Remove(cfgPath))
	d.subscriptionTick(t.Context())
	persisted, err := configstore.Load(cfgPath)
	require.NoError(t, err, "retry did not persist a valid config")
	require.Empty(t, persisted.Revision, "retry did not save just the new runtime list: %+v", persisted)
	require.Len(t, persisted.Connections, 1, "retry did not save just the new runtime list: %+v", persisted)
	require.Equal(t, linkA, persisted.Connections[0].Link, "retry did not save just the new runtime list: %+v", persisted)
	require.Equal(t, applied.Revision, d.Config().Revision, "writing an already live configuration changed its revision")
	assert.Equal(t, applies, runner.applyCalls, "persistence retries reapplied the firewall")
	assert.False(t, d.Status(t.Context()).SavePending, "status must clear the pending save after the retry")
}

// Removed connection IDs retire their tracker history and rule-set files once
// the last flow closes, so credential rotations do not grow without bound.
func TestRetireRemovedConnections(t *testing.T) {
	dir := t.TempDir()
	d := New(Options{RuleSetDir: dir})
	cfg := stageConfig()
	cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	d.cfg = cfg
	memberID := cfg.SubscriptionMembers("feed")[0]
	classFile := filepath.Join(dir, compile.FullClientRuleSetFilename(memberID))
	require.NoError(t, os.WriteFile(classFile, []byte(`{"version":1,"rules":[]}`), 0o600))

	client, inbound := net.Pipe()
	defer client.Close()
	meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 443)}
	flow := d.stats.RoutedConnection(context.Background(), inbound, meta, nil, tagOutbound{tag: memberID})

	next := cfg.Clone()
	var kept []model.Connection
	for _, cn := range next.Connections {
		if cn.ID != memberID {
			kept = append(kept, cn)
		}
	}
	next.Connections = kept
	d.trackRemovedConnectionsLocked(cfg, next)
	d.retireRemovedLocked()
	require.True(t, d.apply.retiredTags[memberID], "a removed tag with live flows must stay tracked")
	_, err := os.Stat(classFile)
	assert.NoError(t, err, "class file removed while flows are live")

	flow.Close()
	d.retireRemovedLocked()
	require.False(t, d.apply.retiredTags[memberID], "tag must retire after its last flow closes")
	_, err = os.Stat(classFile)
	assert.True(t, os.IsNotExist(err), "retired class file not removed")

	// Retirement must forget unused tags and keep class files of reintroduced
	// connections, even if their old flow just closed.
	d.trackRemovedConnectionsLocked(cfg, next)
	require.NoError(t, os.WriteFile(classFile, []byte(`{}`), 0o600))
	d.trackRemovedConnectionsLocked(next, &model.Config{Connections: []model.Connection{{ID: memberID}}})
	d.retireRemovedLocked()
	require.Empty(t, d.apply.retiredTags, "retirement should be complete")
	_, err = os.Stat(classFile)
	assert.NoError(t, err, "retirement removed a reintroduced class")

	require.NoError(t, os.Remove(classFile))
	require.NoError(t, os.Mkdir(classFile, 0o700))
	d.trackRemovedConnectionsLocked(cfg, next)
	d.retireRemovedLocked()
	info, err := os.Stat(classFile)
	require.NoError(t, err, "retirement did not preserve the directory at the class path")
	require.True(t, info.IsDir(), "retirement did not preserve the directory at the class path")
}

func startSubscriptionTestDaemon(t *testing.T, path string) *Daemon {
	t.Helper()
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "startup")
	require.Nil(t, blocked, "startup")
	return d
}

func TestStartupIssuesDistinctRevisions(t *testing.T) {
	holdMemoryLimit(t)
	path := writeSavedConfig(t, quietConfig(t))
	d := startSubscriptionTestDaemon(t, path)
	stale := d.Config()
	require.NotEmpty(t, stale.Revision, "startup must publish a stamped snapshot")
	require.Equal(t, stale.Revision, d.live.Load().Revision, "startup must publish a stamped snapshot")
	changed := d.Config()
	changed.API.NoTokenFrom = []string{"192.0.2.0/24"}
	require.NoError(t, d.Apply(t.Context(), changed))
	d.shutdown()
	d = startSubscriptionTestDaemon(t, path)
	got := d.Config()
	require.NotEmpty(t, got.Revision, "restart reused a previous runtime revision")
	require.NotEqual(t, stale.Revision, got.Revision, "restart reused a previous runtime revision")
	require.NotEqual(t, changed.Revision, got.Revision, "restart reused a previous runtime revision")
	require.ErrorIs(t, d.Apply(t.Context(), stale), ErrStaleConfig, "a draft from before the restart was accepted")
	require.Len(t, d.Config().API.NoTokenFrom, 1, "the rejected draft overwrote the persisted configuration")
}

// A credential rotation changes the member ID; the operator's disabled
// intent must follow a unique endpoint match instead of re-enabling the server.
func TestRotationCarriesDisabledIntent(t *testing.T) {
	cfg := stageConfig()
	cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	var disabledID string
	for i := range cfg.Connections {
		if cfg.Connections[i].Subscription == "feed" && cfg.Connections[i].Link == linkA {
			cfg.Connections[i].Disabled = true
			disabledID = cfg.Connections[i].ID
			break
		}
	}
	// Rotate credentials on the same endpoint: the ID changes, disabled stays.
	rotated := "vless://99999999-8888-7777-6666-555555555555@a.example:443?security=tls#A2"
	next, changed := members.Refresh(cfg, "feed", parseServers(t, rotated, linkB))
	require.True(t, changed, "rotation must change the config")
	found := false
	for _, cn := range next.Connections {
		if cn.Subscription == "feed" && cn.Link == rotated {
			found = true
			assert.True(t, cn.Disabled, "disabled intent lost across credential rotation")
			assert.NotEqual(t, disabledID, cn.ID, "fixture did not rotate the ID")
		}
	}
	require.True(t, found, "rotated member missing")
}

// A manual selection remaps only on a unique endpoint match, and a disabled
// replacement keeps the route blocked rather than silently flowing.
func TestManualRemapUniqueKeepsBlocked(t *testing.T) {
	cfg := stageConfig()
	cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	cfg.Subscriptions[0].Mode = model.SubscriptionManual
	var selected string
	for _, cn := range cfg.Connections {
		if cn.Subscription == "feed" && cn.Link == linkA {
			selected = cn.ID
		}
	}
	cfg.Subscriptions[0].Selected = selected
	for i := range cfg.Connections {
		if cfg.Connections[i].ID == selected {
			cfg.Connections[i].Disabled = true
		}
	}
	rotated := "vless://99999999-8888-7777-6666-555555555555@a.example:443?security=tls#A2"
	next, _ := members.Refresh(cfg, "feed", parseServers(t, rotated, linkB))
	s := next.Subscriptions[0]
	require.Equal(t, model.SubscriptionManual, s.Mode, "manual selection not remapped uniquely: %+v", s)
	require.NotEmpty(t, s.Selected, "manual selection not remapped uniquely: %+v", s)
	require.NotEqual(t, selected, s.Selected, "manual selection not remapped uniquely: %+v", s)
	for _, cn := range next.Connections {
		if cn.ID == s.Selected {
			assert.True(t, cn.Disabled, "remapped manual selection must stay disabled (blocked)")
		}
	}
}

func TestPendingRevisionChangesWithSourceAndRestaging(t *testing.T) {
	holdMemoryLimit(t)
	var body atomic.Pointer[string]
	initial := linkA
	body.Store(&initial)
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(*body.Load()))
	}))
	t.Cleanup(old.Close)
	replacement := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(linkA))
	}))
	t.Cleanup(replacement.Close)

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	d := newMemoryDaemon(t, cfgPath, &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: old.URL, Mode: model.SubscriptionAuto}}
	cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkB))
	require.NoError(t, d.Apply(t.Context(), cfg))
	require.NoError(t, os.Remove(cfgPath))
	require.NoError(t, os.Mkdir(cfgPath, 0o700))
	client, inbound := net.Pipe()
	defer client.Close()
	meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 443)}
	flow := d.stats.RoutedConnection(t.Context(), inbound, meta, nil, tagOutbound{tag: model.TargetDirect})
	defer flow.Close()

	fetch := func() string {
		t.Helper()
		require.NoError(t, d.RefreshSubscription(t.Context(), "feed"))
		st := d.subscriptions.subs["feed"]
		if st.pending == nil {
			return ""
		}
		return st.pending.revision
	}
	first := fetch()
	require.NotEmpty(t, first, "identical downloads should keep the still-pending token")
	require.Equal(t, first, fetch(), "identical downloads should keep the still-pending token")
	unchanged := linkB
	body.Store(&unchanged)
	require.Empty(t, fetch(), "provider withdrawal did not clear the staged list")
	body.Store(&initial)
	second := fetch()
	require.NotEmpty(t, second, "withdrawn and restaged content reused a token")
	require.NotEqual(t, first, second, "withdrawn and restaged content reused a token")
	d.subscriptions.subs["feed"].nextRetry = time.Now().Add(time.Hour)
	next := d.Config()
	next.Subscriptions[0].URL = replacement.URL
	require.ErrorIs(t, d.Apply(t.Context(), next), ErrConfigNotSaved, "bad path should leave the new source live but unsaved")
	require.Nil(t, d.subscriptions.subs["feed"], "old source state retained after the live commit")
	require.Empty(t, d.Config().SubscriptionMembers("feed"), "old members remain live under the new URL")
	d.subscriptionTick(t.Context())
	pending := d.Status(t.Context()).Subscriptions["feed"].PendingRevision
	require.NotEmpty(t, pending, "replacement source should stage a new token")
	require.NotEqual(t, second, pending, "replacement source should stage a new token")
	require.ErrorIs(t, d.ApplyPendingSubscription(t.Context(), "feed", next.Revision, second), ErrStaleRevision, "old source token authorized the new source")
}

func TestForceConfirmationRejectsUnrelatedConfigChange(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/sub", Mode: model.SubscriptionAuto}}
	cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkB))
	require.NoError(t, d.Apply(t.Context(), cfg))
	st := d.subStateLocked("feed")
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA), reason: "manual", revision: d.nextRevisionLocked()}
	confirmed := d.Status(t.Context())
	pending := confirmed.Subscriptions["feed"].PendingRevision
	require.NotEmpty(t, confirmed.ConfigRevision, "missing confirmation revisions")
	require.NotEmpty(t, pending, "missing confirmation revisions")

	next := d.Config()
	next.API.NoTokenFrom = []string{"192.0.2.0/24"}
	require.NoError(t, d.Apply(t.Context(), next))
	current := d.Status(t.Context())
	require.NotEqual(t, confirmed.ConfigRevision, current.ConfigRevision, "unrelated edit must change only the config token")
	require.Equal(t, pending, current.Subscriptions["feed"].PendingRevision, "unrelated edit must change only the config token")
	require.ErrorIs(t, d.ApplyPendingSubscription(t.Context(), "feed", confirmed.ConfigRevision, pending), ErrStaleRevision, "old config authorized a forced apply")
	require.Len(t, d.cfg.Connections, 1, "stale confirmation changed the working or pending list")
	require.Equal(t, linkB, d.cfg.Connections[0].Link, "stale confirmation changed the working or pending list")
	require.NotNil(t, st.pending, "stale confirmation changed the working or pending list")
	require.NoError(t, d.ApplyPendingSubscription(t.Context(), "feed", next.Revision, pending), "fresh confirmation rejected")
	require.Len(t, d.cfg.Connections, 1, "forced apply did not preserve the unrelated configuration change")
	require.Equal(t, linkA, d.cfg.Connections[0].Link, "forced apply did not preserve the unrelated configuration change")
	require.Nil(t, st.pending, "forced apply did not preserve the unrelated configuration change")
	require.Len(t, d.cfg.API.NoTokenFrom, 1, "forced apply did not preserve the unrelated configuration change")
}

func TestURLChangeFetchesAfterRestartWithoutAutoUpdate(t *testing.T) {
	holdMemoryLimit(t)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(linkB))
	}))
	t.Cleanup(feed.Close)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: "https://old.example/sub", Mode: model.SubscriptionManual}}
	cfg, _ = members.Refresh(cfg, "feed", parseServers(t, linkA))
	path := writeSavedConfig(t, cfg)
	d := startSubscriptionTestDaemon(t, path)
	next := d.Config()
	next.Subscriptions[0].URL = feed.URL
	require.NoError(t, d.Apply(t.Context(), next))
	d.shutdown()
	d = startSubscriptionTestDaemon(t, path)
	before := d.Config()
	sub := before.SubscriptionByID("feed")
	require.Equal(t, feed.URL, sub.URL, "replacement source settings did not persist: %+v", sub)
	require.False(t, sub.AutoUpdate, "replacement source settings did not persist: %+v", sub)
	require.True(t, sub.SelectionRequired, "replacement source settings did not persist: %+v", sub)
	require.Empty(t, sub.Selected, "replacement source settings did not persist: %+v", sub)
	require.Empty(t, before.SubscriptionMembers("feed"), "restart resurrected members from the old source")
	d.subscriptionTick(t.Context())
	after := d.Config()
	require.Len(t, after.Connections, 1, "replacement source did not fetch without auto-update: %+v", after.Connections)
	require.Equal(t, linkB, after.Connections[0].Link, "replacement source did not fetch without auto-update: %+v", after.Connections)
	require.Equal(t, model.TargetBlock, d.Status(t.Context()).Subscriptions["feed"].Active, "replacing the source silently released the manual pin")
}

func TestManualRotationRequiresUnambiguousUnchangedProfile(t *testing.T) {
	const rotated = "vless://99999999-8888-7777-6666-555555555555@a.example:443?security=tls#A2"
	const another = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@a.example:443?security=tls#A3"
	const otherTLS = "vless://99999999-8888-7777-6666-555555555555@a.example:443?security=tls&sni=other.example#A2"
	for _, tt := range []struct {
		name string
		old  []string
		next []string
	}{
		{"multiple old profiles", []string{linkA, rotated}, []string{another}},
		{"multiple new profiles", []string{linkA}, []string{rotated, another}},
		{"different TLS identity", []string{linkA}, []string{otherTLS}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _ := members.Refresh(stageConfig(), "feed", parseServers(t, tt.old...))
			sub := cfg.SubscriptionByID("feed")
			sub.Mode = model.SubscriptionManual
			for i := range cfg.Connections {
				if cn := &cfg.Connections[i]; cn.Link == linkA {
					sub.Selected = cn.ID
					cn.Disabled = true
					break
				}
			}
			next, changed := members.Refresh(cfg, "feed", parseServers(t, tt.next...))
			s := next.SubscriptionByID("feed")
			require.True(t, changed, "non-unique or changed profile must not get the old pin: %+v", s)
			require.Equal(t, model.SubscriptionManual, s.Mode, "non-unique or changed profile must not get the old pin: %+v", s)
			require.True(t, s.SelectionRequired, "non-unique or changed profile must not get the old pin: %+v", s)
			require.Empty(t, s.Selected, "non-unique or changed profile must not get the old pin: %+v", s)
			for _, cn := range next.Connections {
				assert.False(t, cn.Disabled, "ambiguous rotation transferred disabled state to %q", cn.ID)
			}
		})
	}
}

func TestIdenticalFetchHonorsApplyBackoff(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(linkA))
	}))
	t.Cleanup(feed.Close)
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := stageConfig()
	cfg.Subscriptions[0].URL = feed.URL
	cfg.Intercept.Mode = model.InterceptTProxy
	d.cfg = cfg
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyUnavailable}
	}
	require.Error(t, d.RefreshSubscription(t.Context(), "feed"), "fixture should fail the activation preflight")
	st := d.subscriptions.subs["feed"]
	retry, failures := st.nextApplyRetry, st.applyFailures
	require.NotNil(t, st.pending, "transient failure must keep the staged list and set backoff")
	require.NotEmpty(t, st.pending.revision, "transient failure must keep the staged list and set backoff")
	require.Equal(t, 1, failures, "transient failure must keep the staged list and set backoff")
	require.True(t, time.Now().Before(retry), "transient failure must keep the staged list and set backoff")
	pendingRevision := st.pending.revision
	require.NoError(t, d.RefreshSubscription(t.Context(), "feed"), "an identical re-fetch must not retry activation yet")
	require.NotNil(t, st.pending, "identical re-fetch invalidated the pending confirmation")
	require.Equal(t, pendingRevision, st.pending.revision, "identical re-fetch invalidated the pending confirmation")
	require.True(t, st.nextApplyRetry.Equal(retry), "re-fetching identical content consumed an extra apply attempt")
	require.Equal(t, failures, st.applyFailures, "re-fetching identical content consumed an extra apply attempt")
}

func TestFirstListStagedWithoutAutoUpdateDoesNotRefetch(t *testing.T) {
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
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: feed.URL, Mode: model.SubscriptionAuto}}
	require.NoError(t, d.Apply(t.Context(), cfg))
	client, inbound := net.Pipe()
	defer client.Close()
	meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 443)}
	flow := d.stats.RoutedConnection(t.Context(), inbound, meta, nil, tagOutbound{tag: model.TargetDirect})
	defer flow.Close()

	d.subscriptionTick(t.Context())
	pending := d.Status(t.Context()).Subscriptions["feed"].PendingRevision
	require.NotEmpty(t, pending, "first fetch must stage the initial list while traffic is active")
	require.Equal(t, int32(1), fetches.Load(), "first fetch must stage the initial list while traffic is active")
	d.subscriptionTick(t.Context())
	require.Equal(t, pending, d.Status(t.Context()).Subscriptions["feed"].PendingRevision, "the staged first list was fetched again without auto-update")
	require.Equal(t, int32(1), fetches.Load(), "the staged first list was fetched again without auto-update")
	_ = flow.Close()
	d.subscriptionTick(t.Context())
	st := d.Status(t.Context()).Subscriptions["feed"]
	require.False(t, st.Pending, "idle retry must apply the first list without refetching: %+v", st)
	require.Empty(t, st.Error, "idle retry must apply the first list without refetching: %+v", st)
	require.Equal(t, int32(1), fetches.Load(), "idle retry must apply the first list without refetching: %+v", st)
	require.Len(t, d.cfg.SubscriptionMembers("feed"), 1, "idle retry must apply the first list without refetching: %+v", st)
}

func TestUnsafeSavedSubscriptionLeavesManagementAvailable(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://feed.example/sub", Mode: model.SubscriptionAuto}}
	cfg.Connections = []model.Connection{{
		ID: "feed-member", Type: model.ConnSingBox, Subscription: "feed",
		Outbound: map[string]any{
			"type": "hysteria2", "server": "proxy.example", "server_port": 443,
			"server_ports": []string{"20000:30000"}, "password": "fixture",
			"tls": map[string]any{"enabled": true},
		},
	}}
	path := writeSavedConfig(t, cfg)
	stale := [3]string{"nat", "PREROUTING", netfilter.ChainTCP}
	runner := &recoveryFirewall{
		jumps:  map[[3]string]bool{stale: true},
		chains: make(map[[2]string]bool),
	}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "expected management-only startup")
	require.NotNil(t, blocked, "expected management-only startup")
	require.False(t, runner.jumps[stale], "unsafe saved profile left interception active")
	require.False(t, d.Status(t.Context()).Firewall, "unsafe saved profile left interception active")
	draft := d.Config()
	require.NotNil(t, draft, "management did not receive the original configuration and revision")
	require.NotEmpty(t, draft.Revision, "management did not receive the original configuration and revision")
	require.Len(t, draft.Connections, 1, "management did not receive the original configuration and revision")
	draft.Subscriptions[0].Disabled = true
	require.NoError(t, d.Apply(t.Context(), draft), "could not recover by disabling the subscription")
	select {
	case <-blocked:
	default:
		require.FailNow(t, "successful Apply did not release management-only startup")
	}
	require.True(t, d.Status(t.Context()).Firewall, "recovery did not activate the corrected configuration")
	require.True(t, d.Config().Subscriptions[0].Disabled, "recovery did not activate the corrected configuration")
}
