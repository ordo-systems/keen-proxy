package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	submembers "github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tagOutbound struct {
	adapter.Outbound
	tag string
}

func (o tagOutbound) Tag() string { return o.tag }

func TestPickSubscriptionManual(t *testing.T) {
	sc := compile.SubscriptionChain{ID: "feed", Mode: model.SubscriptionManual, Selected: "feed-b", Members: []string{"feed-a", "feed-b"}}
	assert.Equal(t, "feed-b", pickSubscription(sc, "feed-a", map[string]*health{}, time.Now(), time.Minute, time.Minute), "manual must honor selected")
	sc.Selected = "gone"
	assert.Equal(t, model.TargetBlock, pickSubscription(sc, "feed-a", map[string]*health{}, time.Now(), time.Minute, time.Minute), "missing manual selection must block")
}

func TestPickSubscriptionAuto(t *testing.T) {
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	now := t0.Add(10 * time.Minute)
	sc := compile.SubscriptionChain{ID: "feed", Mode: model.SubscriptionAuto, Members: []string{"a", "b", "c"}}
	hs := map[string]*health{}
	set := func(id string, ok bool, lat time.Duration) {
		if hs[id] == nil {
			hs[id] = &health{}
		}
		hs[id].record(ok, lat, "", now)
	}
	const down = time.Minute

	// Close latencies must not flap.
	set("a", true, 100*time.Millisecond)
	set("b", true, 80*time.Millisecond)
	set("c", true, 90*time.Millisecond)
	assert.Equal(t, "a", pickSubscription(sc, "a", hs, now, down, down), "small improvement must keep current")
	// A clearly faster server wins.
	set("b", true, 30*time.Millisecond)
	assert.Equal(t, "b", pickSubscription(sc, "a", hs, now, down, down), "2x improvement must switch")
	// Current down beyond hysteresis moves to the best responsive member.
	set("b", false, 0)
	hs["b"].since = now.Add(-2 * time.Minute)
	assert.Equal(t, "c", pickSubscription(sc, "b", hs, now, down, down), "down member must fail over")
	// All down keeps the current member.
	set("a", false, 0)
	set("c", false, 0)
	hs["a"].since = now.Add(-2 * time.Minute)
	hs["c"].since = now.Add(-2 * time.Minute)
	assert.Equal(t, "b", pickSubscription(sc, "b", hs, now, down, down), "all down must keep current")
	// Untested members keep the current selection.
	assert.Equal(t, "a", pickSubscription(sc, "a", map[string]*health{}, now, down, down), "before probes")
	// Block-only chains stay blocked.
	blocked := compile.SubscriptionChain{ID: "feed", Members: []string{model.TargetBlock}}
	assert.Equal(t, model.TargetBlock, pickSubscription(blocked, "", hs, now, down, down), "blocked")
}

func stageConfig() *model.Config {
	c := &model.Config{}
	c.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: "https://provider.example/sub", Mode: model.SubscriptionAuto}}
	c.Connections = []model.Connection{
		{ID: "plain", Name: "Plain", Type: model.ConnLink, Link: "trojan://pw@plain.example:443#Plain"},
	}
	c.Defaults()
	return c
}

func parseServers(t *testing.T, links ...string) []subscription.Server {
	t.Helper()
	body := ""
	for _, l := range links {
		body += l + "\n"
	}
	servers, err := subscription.Parse([]byte(body))
	require.NoError(t, err)
	return servers
}

const linkA = "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A"
const linkB = "trojan://pw@b.example:443#B"

func TestStageRefreshedConfigMaterializes(t *testing.T) {
	cfg := stageConfig()
	next, changed := submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	require.True(t, changed, "first materialization must report a change")
	require.Len(t, next.Connections, 3, "connections")
	members := next.SubscriptionMembers("feed")
	require.Len(t, members, 2, "members: %v", members)
	for _, cn := range next.Connections {
		if cn.Subscription == "feed" {
			assert.NotEmpty(t, cn.Name, "member without a display name")
		}
	}
	require.NoError(t, next.Validate(), "refreshed config invalid")
	// Same feed again: no change.
	_, changedAgain := submembers.Refresh(next, "feed", parseServers(t, linkA, linkB))
	assert.False(t, changedAgain, "identical feed reported as changed")
}

func TestStageRefreshedConfigStableOrder(t *testing.T) {
	cfg := stageConfig()
	next, _ := submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	reordered, changed := submembers.Refresh(next, "feed", parseServers(t, linkB, linkA))
	assert.False(t, changed, "provider reshuffle must not change the config")
	for i, cn := range next.Connections {
		assert.Equal(t, cn.ID, reordered.Connections[i].ID, "member order is not stable")
	}
}

// TestStageRefreshedConfigPlacesMembers checks that refreshed members replace
// the feed where it lived, or follow standalone connections on first refresh.
func TestStageRefreshedConfigPlacesMembers(t *testing.T) {
	before := model.Connection{ID: "before", Type: model.ConnLink, Link: "trojan://pw@before.example:443#Before"}
	after := model.Connection{ID: "after", Type: model.ConnLink, Link: "trojan://pw@after.example:443#After"}
	member := model.Connection{ID: "feed-m-existing", Type: model.ConnLink, Link: linkA, Subscription: "feed"}
	tests := []struct {
		name  string
		conns []model.Connection
		want  []string
	}{
		{name: "first refresh", conns: []model.Connection{before, after}, want: []string{"before", "after", "*", "*"}},
		{name: "between standalone", conns: []model.Connection{before, member, after}, want: []string{"before", "*", "*", "after"}},
		{name: "only members", conns: []model.Connection{member}, want: []string{"*", "*"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := stageConfig()
			cfg.Connections = tt.conns
			next, _ := submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
			got := make([]string, 0, len(next.Connections))
			for _, cn := range next.Connections {
				if cn.Subscription == "feed" {
					got = append(got, "*")
				} else {
					got = append(got, cn.ID)
				}
			}
			require.Equal(t, tt.want, got, "connection order")
		})
	}
}

func TestStageRefreshedConfigPreservesDisabled(t *testing.T) {
	cfg := stageConfig()
	next, _ := submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	for i := range next.Connections {
		if next.Connections[i].Subscription == "feed" {
			next.Connections[i].Disabled = true
			break
		}
	}
	again, _ := submembers.Refresh(next, "feed", parseServers(t, linkA, linkB))
	found := false
	for _, cn := range again.Connections {
		if cn.Subscription == "feed" && cn.Disabled {
			found = true
		}
	}
	assert.True(t, found, "disabled flag lost across refresh")
}

func TestStageRefreshedConfigRemapsManualSelection(t *testing.T) {
	cfg := stageConfig()
	next, _ := submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	next.Subscriptions[0].Mode = model.SubscriptionManual
	var selected string
	for _, cn := range next.Connections {
		if cn.Subscription == "feed" && cn.Link == linkA {
			selected = cn.ID
		}
	}
	next.Subscriptions[0].Selected = selected
	// Rotate credentials on the same endpoint: the ID changes, selection follows.
	rotated := "vless://99999999-8888-7777-6666-555555555555@a.example:443?security=tls#A2"
	refreshed, changed := submembers.Refresh(next, "feed", parseServers(t, rotated, linkB))
	require.True(t, changed, "credential rotation must change the config")
	s := refreshed.Subscriptions[0]
	require.Equal(t, model.SubscriptionManual, s.Mode, "selection not remapped: %+v", s)
	require.NotEmpty(t, s.Selected, "selection not remapped: %+v", s)
	require.NotEqual(t, selected, s.Selected, "selection not remapped: %+v", s)
	for _, cn := range refreshed.Connections {
		if cn.ID == s.Selected {
			assert.Equal(t, rotated, cn.Link, "remapped selection points at the wrong server")
		}
	}
	// Losing the pin must not authorize automatic routing, even after restart.
	dropped, _ := submembers.Refresh(refreshed, "feed", parseServers(t, linkB))
	raw, err := dropped.Marshal()
	require.NoError(t, err)
	reloaded, err := model.Parse(raw)
	require.NoError(t, err, "lost pin must survive a restart")
	// Even if the formerly selected server returns, only the operator can
	// release a lost selection.
	returned, _ := submembers.Refresh(reloaded, "feed", parseServers(t, rotated, linkB))
	for _, cfg := range []*model.Config{dropped, reloaded, returned} {
		s := cfg.Subscriptions[0]
		require.Equal(t, model.SubscriptionManual, s.Mode, "lost pin must require explicit selection: %+v", s)
		require.Empty(t, s.Selected, "lost pin must require explicit selection: %+v", s)
		require.True(t, s.SelectionRequired, "lost pin must require explicit selection: %+v", s)
	}
}

func TestStageRefreshedConfigNameOnly(t *testing.T) {
	cfg := stageConfig()
	next, _ := submembers.Refresh(cfg, "feed", parseServers(t, linkA))
	renamed := "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#NewName"
	refreshed, changed := submembers.Refresh(next, "feed", parseServers(t, renamed))
	require.True(t, changed, "rename must persist")
	assert.Equal(t, "NewName", refreshed.Connections[len(refreshed.Connections)-1].Name, "name not updated")
}

func TestFetchBackoff(t *testing.T) {
	prev := time.Duration(0)
	for i := 1; i <= 10; i++ {
		d := fetchBackoff(i)
		require.GreaterOrEqual(t, d, prev, "backoff decreased at %d", i)
		require.LessOrEqual(t, d, 10*time.Minute, "backoff exceeds cap: %v", d)
		prev = d
	}
	assert.Equal(t, 30*time.Second, fetchBackoff(1), "first backoff")
}

// selectorNow reports the member the live engine currently routes through.
func selectorNow(t *testing.T, d *Daemon, tag string) string {
	t.Helper()
	o, _, ok := d.eng.Outbound(tag)
	require.True(t, ok, "selector %q not running", tag)
	g, ok := o.(adapter.OutboundGroup)
	require.True(t, ok, "%q is not an outbound group", tag)
	sel := g.Selected("tcp")
	if sel == nil {
		return ""
	}
	return sel.Tag()
}

func TestManualBackupsRefresh(t *testing.T) {
	const linkC = "trojan://pw@c.example:443#C"
	const rotated = "trojan://new@b.example:443#B"
	cfg := stageConfig()
	cfg.Subscriptions[0].Mode = model.SubscriptionManual
	cfg, _ = submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkC, linkB))
	members := membersByLink(t, cfg)
	primary, first, second := members[linkA].ID, members[linkB].ID, members[linkC].ID
	cfg.Subscriptions[0].ManualBackups = []string{first, second}
	check := func(next *model.Config, want ...string) {
		t.Helper()
		sub := next.Subscriptions[0]
		require.Equal(t, primary, sub.Selected, "primary = %q, selection required = %t, backups = %v; want primary %q and backups %v",
			sub.Selected, sub.SelectionRequired, sub.ManualBackups, primary, want)
		require.False(t, sub.SelectionRequired, "primary = %q, selection required = %t, backups = %v; want primary %q and backups %v",
			sub.Selected, sub.SelectionRequired, sub.ManualBackups, primary, want)
		require.Equal(t, want, sub.ManualBackups, "primary = %q, selection required = %t, backups = %v; want primary %q and backups %v",
			sub.Selected, sub.SelectionRequired, sub.ManualBackups, primary, want)
		require.NoError(t, next.Validate())
	}
	shuffled, changed := submembers.Refresh(cfg, "feed", parseServers(t, linkC, linkB, linkA))
	assert.False(t, changed, "provider reshuffle changed config")
	check(shuffled, first, second)
	// A JSON client can explicitly send an empty array instead of omitting it.
	shuffled.Subscriptions[0].ManualBackups = []string{}
	_, changed = submembers.Refresh(shuffled, "feed", parseServers(t, linkA, linkB, linkC))
	require.False(t, changed, "empty backup list triggered a redundant refresh Apply")

	next, changed := submembers.Refresh(cfg, "feed", parseServers(t, linkC, linkA, rotated))
	replacement := membersByLink(t, next)[rotated].ID
	require.True(t, changed, "rotated profile did not get a new ID: %q, previous %q", replacement, first)
	require.NotEmpty(t, replacement, "rotated profile did not get a new ID: %q, previous %q", replacement, first)
	require.NotEqual(t, first, replacement, "rotated profile did not get a new ID: %q, previous %q", replacement, first)
	check(next, replacement, second)

	ambiguous, _ := submembers.Refresh(next, "feed", parseServers(t, linkC, linkA,
		"trojan://two@b.example:443#B2", "trojan://three@b.example:443#B3"))
	check(ambiguous, second)

	for _, remaining := range []string{linkA, rotated} {
		dropped, _ := submembers.Refresh(next, "feed", parseServers(t, remaining))
		sub := dropped.Subscriptions[0]
		require.Empty(t, sub.ManualBackups, "unexpected selection after member removal: %+v", sub)
		require.Equal(t, remaining != linkA, sub.SelectionRequired, "unexpected selection after member removal: %+v", sub)
	}
	next.DNS.Connection = "feed"
	draft := next.Clone()
	require.True(t, dnsRouteMatches(next, draft), "identical DNS route rejected")
	draft.Subscriptions[0].ManualBackups = []string{second, replacement}
	require.False(t, dnsRouteMatches(next, draft), "DNS route comparison ignored changed manual order")
}

// Exercise the live selector without opening inbound listeners.
func applySubscriptionOutbounds(t *testing.T, d *Daemon) bool {
	t.Helper()
	out, err := compile.Compile(compile.Input{Config: d.cfg, RuleSetDir: d.opt.RuleSetDir})
	require.NoError(t, err)
	var compiled struct {
		Outbounds json.RawMessage `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal(out.SingBox, &compiled))
	raw, err := json.Marshal(compiled)
	require.NoError(t, err)
	restarted, err := d.eng.Apply(raw)
	require.NoError(t, err)
	d.subscriptions.subChains = out.Subscriptions
	d.reselectLocked()
	return restarted
}

func TestManualBackupApply(t *testing.T) {
	for _, scenario := range []string{"new probe target", "rollback", "rollback with disabled primary"} {
		t.Run(scenario, func(t *testing.T) {
			disablePrimary := scenario == "rollback with disabled primary"
			rollback := scenario == "rollback" || disablePrimary
			runner := &failedRestoreSequence{}
			d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
			t.Cleanup(d.shutdown)
			cfg := quietConfig(t)
			cfg.Subscriptions = stageConfig().Subscriptions
			cfg, _ = submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB, "trojan://pw@c.example:443#C"))
			m := cfg.SubscriptionMembers("feed")
			s := &cfg.Subscriptions[0]
			s.Mode, s.Selected = model.SubscriptionManual, m[0]
			if rollback {
				s.ManualBackups = []string{m[1]}
			}
			require.NoError(t, d.Apply(t.Context(), cfg))
			now := time.Now()
			for i, id := range m {
				d.failover.health[id] = &health{}
				d.failover.health[id].record(i != 0, time.Millisecond, "", now.Add(-time.Hour))
			}
			d.switchSubscriptionsLocked(now)
			check := func(want string) {
				t.Helper()
				got := selectorNow(t, d, compile.SubscriptionTagPrefix+"feed")
				require.Equal(t, want, got, "selector %q, status %q, want %q", got, d.failover.activeLocked("feed"), want)
				require.Equal(t, want, d.Status(t.Context()).Subscriptions["feed"].Active, "selector %q, status %q, want %q", got, d.failover.activeLocked("feed"), want)
			}
			draft := d.Config()
			if rollback {
				check(m[1])
				d.failover.healthLocked(m[0]).record(true, time.Millisecond, "", now)
				draft.Subscriptions[0].Selected = m[2]
				if disablePrimary {
					for i := range draft.Connections {
						if draft.Connections[i].ID == m[0] {
							draft.Connections[i].Disabled = true
						}
					}
				}
				fail := errors.New("fixture restore failure")
				runner.errs = []error{fail}
				core := d.eng.Generation()
				require.ErrorIs(t, d.Apply(t.Context(), draft), fail, "want firewall failure")
				restoredCore := d.eng.Generation()
				require.Equal(t, disablePrimary, restoredCore != core, "core generation changed across rollback")
				check(m[1])
				got := d.Status(t.Context()).Health[m[0]]
				require.True(t, got.OK, "rollback did not restore the former primary's successful probe at %v: %+v", now, got)
				require.False(t, got.Unknown, "rollback did not restore the former primary's successful probe at %v: %+v", now, got)
				require.True(t, got.Checked.Equal(now), "rollback did not restore the former primary's successful probe at %v: %+v", now, got)
				require.NoError(t, d.Apply(t.Context(), draft))
				require.Equal(t, disablePrimary, d.eng.Generation() != restoredCore, "core generation changed on retry")
				check(m[2])
				if disablePrimary {
					require.Nil(t, d.failover.healthLocked(m[0]), "successful retry retained cached health for the disabled former primary")
				}
				return
			}
			check(m[0])
			draft.Failover.URL = "https://new.example/probe"
			draft.Subscriptions[0].ManualBackups = []string{m[1]}
			require.NoError(t, d.Apply(t.Context(), draft))
			check(m[0])
		})
	}
}

func TestManualBackupOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := quietConfig(t)
	cfg.Subscriptions = stageConfig().Subscriptions
	cfg, _ = submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB,
		"trojan://pw@c.example:443#C", "trojan://pw@d.example:443#D"))
	m := cfg.SubscriptionMembers("feed")
	s := &cfg.Subscriptions[0]
	s.Mode, s.Selected = model.SubscriptionManual, m[0]
	const tag = compile.SubscriptionTagPrefix + "feed"
	if !t.Run("save", func(t *testing.T) {
		d := newMemoryDaemon(t, path, &gateRunner{})
		t.Cleanup(d.shutdown)
		require.NoError(t, d.Apply(t.Context(), cfg))
		_, core, ok := d.eng.Outbound(tag)
		require.True(t, ok, "selector is not running")
		draft := d.Config()
		draft.Subscriptions[0].ManualBackups = []string{m[3], m[2]}
		require.NoError(t, d.Apply(t.Context(), draft))
		require.NoError(t, core.Err(), "adding backups restarted the engine")
	}) {
		return
	}

	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	require.NoError(t, err, "reload saved configuration")
	require.Nil(t, blocked, "reload saved configuration")
	require.Equal(t, []string{m[3], m[2]}, d.Config().Subscriptions[0].ManualBackups, "reloaded backups")
	now := time.Now()
	down := time.Duration(cfg.Failover.DownAfter) * time.Second
	up := time.Duration(cfg.Failover.UpAfter) * time.Second
	for i, id := range m {
		d.failover.health[id] = &health{}
		d.failover.health[id].record(i != 0, time.Duration(i)*time.Millisecond, "", now)
	}
	check := func(at time.Time, want string) {
		t.Helper()
		d.switchSubscriptionsLocked(at)
		active := d.Status(t.Context()).Subscriptions["feed"].Active
		got := selectorNow(t, d, tag)
		require.Equal(t, want, got, "selector %q, status %q, want %q", got, active, want)
		require.Equal(t, want, active, "selector %q, status %q, want %q", got, active, want)
	}
	check(now, m[0])
	check(now.Add(down), m[3])
	d.failover.healthLocked(m[3]).record(false, 0, "", now.Add(down))
	check(now.Add(2*down), m[2])
	d.failover.healthLocked(m[0]).record(true, time.Millisecond, "", now.Add(2*down))
	d.reselectLocked()
	check(now.Add(2*down), m[2])
	check(now.Add(2*down+up), m[0])
	disable := func(id string) {
		t.Helper()
		draft := d.Config()
		for i := range draft.Connections {
			if draft.Connections[i].ID == id {
				draft.Connections[i].Disabled = true
			}
		}
		require.NoError(t, d.Apply(t.Context(), draft))
	}
	disable(m[3])
	// Even a successful probe result must not make a disabled backup eligible.
	d.failover.health[m[3]] = &health{}
	d.failover.health[m[3]].record(true, time.Millisecond, "", now.Add(2*down+up))
	d.failover.healthLocked(m[0]).record(false, 0, "", now.Add(2*down+up))
	check(now.Add(3*down+up), m[2])
	disable(m[0])
	check(now.Add(3*down+up), model.TargetBlock)
}

func TestManualSelectionSwitchesBackToFirstMember(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := stageConfig()
	cfg.Subscriptions[0].Mode = model.SubscriptionManual
	cfg, _ = submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	members := cfg.SubscriptionMembers("feed")
	require.Len(t, members, 2, "members: %v", members)
	first, second := members[0], members[1]
	cfg.Subscriptions[0].Selected = second
	d.cfg = cfg

	applySubscriptionOutbounds(t, d)
	defer d.eng.Close()
	require.Equal(t, second, selectorNow(t, d, compile.SubscriptionTagPrefix+"feed"), "initial manual selection")

	// Selecting the first member again changes no engine bytes; the live
	// selector must still move back from second to first.
	cfg.Subscriptions[0].Selected = first
	require.False(t, applySubscriptionOutbounds(t, d), "manual selection must not restart the engine")
	assert.Equal(t, first, selectorNow(t, d, compile.SubscriptionTagPrefix+"feed"), "B -> A without restart")
	assert.Equal(t, first, d.failover.activeLocked("feed"), "status active")
}

func TestRefreshRejectedByValidationKeepsConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	d := New(Options{RuleSetDir: dir, ConfigPath: cfgPath})
	cfg := stageConfig()
	cfg.DNS.Route = "connection"
	cfg.DNS.Connection = "feed"
	cfg.DNS.Failure = "strict"
	cfg.DNS.Upstreams = []string{"https://dns.example/dns-query"}
	cfg.DNS.Bootstrap = map[string]string{"dns.example": "127.0.0.1"}
	cfg.Defaults()
	// An empty feed is a valid strict-DNS target today.
	require.NoError(t, cfg.Validate(), "empty feed must be valid for strict DNS")
	d.cfg = cfg
	before, err := cfg.Marshal()
	require.NoError(t, err)
	// The feed then materializes an engine-valid outbound that strict DNS
	// forbids; applying it must fail before any runtime or disk change.
	next, changed := submembers.Refresh(cfg, "feed", []subscription.Server{{
		Name: "st", Outbound: map[string]any{"type": "shadowtls", "server": "st.example", "server_port": 443, "version": 3, "password": "pw"},
	}})
	require.True(t, changed, "materialization must report a change")
	require.ErrorIs(t, d.applySubscriptionConfigLocked(context.Background(), next, "feed", "periodic", true), errInvalidRevision, "validation must reject the shadowtls member for strict DNS")
	assert.Same(t, cfg, d.cfg, "rejected refresh replaced the live config")
	after, err := d.cfg.Marshal()
	require.NoError(t, err)
	assert.Equal(t, before, after, "rejected refresh changed the config")
	_, err = os.Stat(cfgPath)
	assert.True(t, os.IsNotExist(err), "rejected refresh persisted a config")
}

func TestSubscriptionRefreshLegacyJSONOptionsOverLoopback(t *testing.T) {
	holdMemoryLimit(t)
	body := `[
		{"type":"socks","tag":"First","server":"127.0.0.1","server_port":1080,"network":["tcp","udp"]},
		{"type":"socks","tag":"Second","server":"127.0.0.1","server_port":1081,"network":["tcp","udp"]}
	]`
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(feed.Close)

	path := filepath.Join(t.TempDir(), "config.yaml")
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{
		ID: "feed", Name: "Feed", URL: feed.URL, Mode: model.SubscriptionManual, Selected: legacyFeedIDOne,
	}}
	cfg.Connections = []model.Connection{
		{
			ID: legacyFeedIDOne, Name: "First", Subscription: "feed", Type: model.ConnSingBox,
			Outbound: map[string]any{"type": "socks", "server": "127.0.0.1", "server_port": 1080},
		},
		{
			ID: legacyFeedIDTwo, Name: "Second", Subscription: "feed", Type: model.ConnSingBox, Disabled: true,
			Outbound: map[string]any{"type": "socks", "server": "127.0.0.1", "server_port": 1081},
		},
	}
	require.NoError(t, d.Apply(t.Context(), cfg), "apply 1.0 profile shape")

	assertIntent := func(cfg *model.Config) (selected, disabled string) {
		t.Helper()
		for _, cn := range cfg.Connections {
			if cn.Subscription != "feed" {
				continue
			}
			require.NotNil(t, cn.Outbound["network"], "refresh did not apply the provider's network option")
			switch fmt.Sprint(cn.Outbound["server_port"]) {
			case "1080":
				requireOpaqueFeedMemberID(t, cn.ID, legacyFeedIDOne)
				require.False(t, cn.Disabled, "selected SOCKS endpoint became disabled")
				selected = cn.ID
			case "1081":
				requireOpaqueFeedMemberID(t, cn.ID, legacyFeedIDTwo)
				require.True(t, cn.Disabled, "disabled SOCKS endpoint became enabled")
				disabled = cn.ID
			default:
				require.FailNowf(t, "unexpected SOCKS endpoint", "%+v", cn.Outbound)
			}
		}
		sub := cfg.SubscriptionByID("feed")
		require.NotEmpty(t, selected, "refresh lost legacy intent: %+v", sub)
		require.NotEmpty(t, disabled, "refresh lost legacy intent: %+v", sub)
		require.Equal(t, selected, sub.Selected, "refresh lost legacy intent: %+v", sub)
		require.False(t, sub.SelectionRequired, "refresh lost legacy intent: %+v", sub)
		return selected, disabled
	}
	require.NoError(t, d.RefreshSubscription(t.Context(), "feed"), "refresh unchanged provider JSON")
	first := d.Config()
	selected, disabled := assertIntent(first)
	require.Equal(t, selected, selectorNow(t, d, compile.SubscriptionTagPrefix+"feed"), "live selector")
	require.NoError(t, d.RefreshSubscription(t.Context(), "feed"), "repeat refresh")
	again := d.Config()
	a, b := assertIntent(again)
	require.Equal(t, selected, a, "repeat refresh changed the migrated config")
	require.Equal(t, disabled, b, "repeat refresh changed the migrated config")
	require.Equal(t, first.Revision, again.Revision, "repeat refresh changed the migrated config")
	reloaded, err := configstore.Load(path)
	require.NoError(t, err, "reload migrated configuration")
	a, b = assertIntent(reloaded)
	require.Equal(t, selected, a, "reload changed the migrated member IDs")
	require.Equal(t, disabled, b, "reload changed the migrated member IDs")
}

func TestRefreshClashYAMLPreservesLastGoodAndMemberID(t *testing.T) {
	holdMemoryLimit(t)
	initial := `proxies:
  - name: Original
    type: trojan
    server: 127.0.0.1
    port: 8443
    password: sample-refresh-password
`
	renamed := strings.Replace(initial, "name: Original", "name: Renamed", 1)
	var body atomic.Pointer[string]
	body.Store(&initial)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write([]byte(*body.Load()))
	}))
	t.Cleanup(feed.Close)

	path := filepath.Join(t.TempDir(), "config.yaml")
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: feed.URL, Mode: model.SubscriptionManual}}
	require.NoError(t, d.Apply(t.Context(), cfg))
	require.NoError(t, d.RefreshSubscription(t.Context(), "feed"), "initial YAML refresh")
	good := d.Config()
	require.Len(t, good.Connections, 1, "initial YAML refresh did not materialize the expected member: %+v", good.Connections)
	require.Equal(t, "Original", good.Connections[0].Name, "initial YAML refresh did not materialize the expected member: %+v", good.Connections)
	require.Equal(t, model.ConnSingBox, good.Connections[0].Type, "initial YAML refresh did not materialize the expected member: %+v", good.Connections)
	id := good.Connections[0].ID
	tag := compile.SubscriptionTagPrefix + "feed"
	require.Equal(t, id, selectorNow(t, d, tag), "live selector")
	saved, err := os.ReadFile(path)
	require.NoError(t, err)

	for _, invalid := range []struct {
		name string
		body string
	}{
		{name: "invalid-list", body: "proxies: {name: not-a-list}\n"},
		{name: "truncated-after-valid-proxy", body: renamed + "  - {name: Backup, server:"},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			body.Store(&invalid.body)
			require.Error(t, d.RefreshSubscription(t.Context(), "feed"), "invalid provider YAML was accepted")
			st := d.Status(t.Context()).Subscriptions["feed"]
			require.NotEmpty(t, st.Error, "invalid refresh did not report a failure without staging: %+v", st)
			require.False(t, st.Pending, "invalid refresh did not report a failure without staging: %+v", st)
			current := d.Config()
			require.Equal(t, good.Connections, current.Connections, "invalid refresh replaced the working list or live selection")
			require.Equal(t, id, selectorNow(t, d, tag), "invalid refresh replaced the working list or live selection")
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, saved, after, "invalid refresh changed the saved configuration")
		})
	}

	body.Store(&renamed)
	require.NoError(t, d.RefreshSubscription(t.Context(), "feed"), "valid YAML refresh after failure")
	updated := d.Config()
	require.Len(t, updated.Connections, 1, "rename did not update the name and preserve ID %q: %+v", id, updated.Connections)
	require.Equal(t, "Renamed", updated.Connections[0].Name, "rename did not update the name and preserve ID %q: %+v", id, updated.Connections)
	require.Equal(t, id, updated.Connections[0].ID, "rename did not update the name and preserve ID %q: %+v", id, updated.Connections)
	st := d.Status(t.Context()).Subscriptions["feed"]
	require.Empty(t, st.Error, "rename did not clear the error and keep the live selection: %+v", st)
	require.False(t, st.Pending, "rename did not clear the error and keep the live selection: %+v", st)
	require.Equal(t, id, selectorNow(t, d, tag), "rename did not clear the error and keep the live selection: %+v", st)
}

func TestOversizedRefreshKeepsWorkingConfigAndRetries(t *testing.T) {
	holdMemoryLimit(t)
	var body atomic.Pointer[string]
	// A small, valid link list fits comfortably within the per-feed limit.
	const privateName = "private-provider-label"
	oversized := strings.TrimSuffix(linkA, "#A") + "#" + privateName + strings.Repeat("n", 16<<10)
	body.Store(&oversized)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(*body.Load()))
	}))
	t.Cleanup(feed.Close)

	path := filepath.Join(t.TempDir(), "config.yaml")
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: feed.URL, Mode: model.SubscriptionAuto, AutoUpdate: true, RefreshInterval: 600}}
	// JSON's HTML escapes fill the budget without a large YAML fixture.
	cfg.Groups = []model.Group{{Name: strings.Repeat("<", (MaxConfigJSONBytes-(8<<10))/6), Target: model.TargetDirect, Disabled: true}}
	cfg, _ = submembers.Refresh(cfg, "feed", parseServers(t, linkB))
	require.NoError(t, d.Apply(t.Context(), cfg))
	committed := d.cfg
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	n := len(raw) + 1
	require.LessOrEqual(t, n, MaxConfigJSONBytes, "fixture did not fit before refresh or will not exceed the JSON budget after it: %d bytes", n)
	require.Greater(t, n+len(oversized)-len(linkB), MaxConfigJSONBytes, "fixture did not fit before refresh or will not exceed the JSON budget after it: %d bytes", n)
	before, err := configstore.Load(path)
	require.NoError(t, err)
	oldMember := cfg.SubscriptionMembers("feed")[0]
	err = d.RefreshSubscription(t.Context(), "feed")
	require.ErrorIs(t, err, errInvalidRevision, "expected actionable oversized config rejection")
	require.Contains(t, err.Error(), "use a smaller feed", "expected actionable oversized config rejection")
	require.NotContains(t, err.Error(), privateName, "oversized refresh exposed feed details")
	st := d.Status(t.Context()).Subscriptions["feed"]
	require.False(t, st.Pending, "oversized revision was not discarded with a visible error and backoff: %+v", st)
	require.Equal(t, err.Error(), st.Error, "oversized revision was not discarded with a visible error and backoff: %+v", st)
	require.True(t, time.Now().Before(d.subscriptions.subs["feed"].nextRetry), "oversized revision was not discarded with a visible error and backoff: %+v", st)
	after, err := configstore.Load(path)
	require.NoError(t, err)
	require.Same(t, committed, d.cfg, "oversized refresh changed working configuration, routing, or disk")
	require.Same(t, committed, d.live.Load(), "oversized refresh changed working configuration, routing, or disk")
	require.Equal(t, before, after, "oversized refresh changed working configuration, routing, or disk")
	require.Equal(t, oldMember, selectorNow(t, d, compile.SubscriptionTagPrefix+"feed"), "oversized refresh changed working configuration, routing, or disk")

	recovered := linkA
	body.Store(&recovered)
	d.subscriptions.subs["feed"].nextRetry = time.Now().Add(-time.Second)
	d.subscriptions.subs["feed"].lastCheck = time.Now().Add(-time.Hour)
	d.subscriptionTick(t.Context())
	st = d.Status(t.Context()).Subscriptions["feed"]
	require.Empty(t, st.Error, "valid follow-up did not clear the rejection and activate: %+v", st)
	require.False(t, st.Pending, "valid follow-up did not clear the rejection and activate: %+v", st)
	require.Len(t, d.cfg.Connections, 1, "valid follow-up did not clear the rejection and activate: %+v", st)
	require.Equal(t, linkA, d.cfg.Connections[0].Link, "valid follow-up did not clear the rejection and activate: %+v", st)
}

func TestRefreshedConfigSizeIncludesCommittedRevisionAndNewline(t *testing.T) {
	d := New(Options{})
	d.apply.revisionSeq = 35 // The commit advances to "10" in base 36.
	cfg := stageConfig()
	cfg.Revision = d.apply.revisionEpoch + ":10"
	cfg.Groups = []model.Group{{Name: "<", Target: model.TargetDirect}}
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	left := MaxConfigJSONBytes - len(raw) - 1
	// Each '<' occupies six bytes on the wire with default JSON escaping.
	cfg.Groups[0].Name += strings.Repeat("<", left/6) + strings.Repeat("x", left%6)
	cfg.Revision = ""
	require.NoError(t, d.checkRefreshedConfigSizeLocked(cfg), "configuration exactly at the PUT limit was rejected")
	cfg.Groups[0].Name += "x"
	require.ErrorIs(t, d.checkRefreshedConfigSizeLocked(cfg), errInvalidRevision, "configuration one byte over the PUT limit was accepted")
}

func TestApplyPendingSubscription(t *testing.T) {
	dir := t.TempDir()
	d := New(Options{RuleSetDir: dir, ConfigPath: filepath.Join(dir, "config.yaml")})
	cfg := stageConfig()
	cfg.DNS.Route = "connection"
	cfg.DNS.Connection = "feed"
	cfg.DNS.Failure = "strict"
	cfg.DNS.Upstreams = []string{"https://dns.example/dns-query"}
	cfg.DNS.Bootstrap = map[string]string{"dns.example": "127.0.0.1"}
	cfg.Defaults()
	d.cfg = cfg
	cfg.Revision = d.nextRevisionLocked()
	ctx := context.Background()
	assert.Error(t, d.ApplyPendingSubscription(ctx, "missing", cfg.Revision, "rev"), "unknown subscription accepted")
	assert.ErrorIs(t, d.ApplyPendingSubscription(ctx, "feed", cfg.Revision, "rev"), ErrStaleRevision, "apply without a staged update accepted")
	// Stage a candidate that validation rejects: the override must return the
	// real failure and discard the revision with backoff, so a deterministically
	// invalid feed cannot block future fetches; the live config stays untouched.
	st := d.subStateLocked("feed")
	st.pending = &pendingSubscriptionUpdate{
		servers:  []subscription.Server{{Name: "st", Outbound: map[string]any{"type": "shadowtls", "server": "st.example", "server_port": 443, "version": 3, "password": "pw"}}},
		since:    time.Now(),
		reason:   "manual",
		revision: "rev-invalid",
	}
	require.ErrorIs(t, d.ApplyPendingSubscription(ctx, "feed", cfg.Revision, "rev-other"), ErrStaleRevision, "stale revision must be a conflict")
	require.NotNil(t, st.pending, "stale revision must not discard the staged list")
	require.ErrorIs(t, d.ApplyPendingSubscription(ctx, "feed", cfg.Revision, "rev-invalid"), errInvalidRevision, "invalid staged candidate must fail")
	require.Nil(t, st.pending, "deterministically invalid revision must be discarded, not retried forever")
	assert.NotEmpty(t, st.err, "rejection must stay observable in status")
	assert.True(t, time.Now().Before(st.nextRetry), "rejection must back off the next fetch")
	assert.Same(t, cfg, d.cfg, "failed apply replaced the live config")
	// A transient failure keeps the staged list and backs off activation
	// without starving later downloads of the same feed.
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA, linkB), since: time.Now(), reason: "manual", revision: "rev-2"}
	d.closed = true
	require.Error(t, d.applyPendingLocked(ctx, "feed", true), "stopping daemon must fail the apply")
	d.closed = false
	require.NotNil(t, st.pending, "transient failure dropped the staged list")
	assert.True(t, time.Now().Before(st.nextApplyRetry), "transient failure must back off the next apply attempt")
	assert.Same(t, cfg, d.cfg, "failed apply replaced the live config")
}

func TestSubscriptionInUseAndDown(t *testing.T) {
	d := New(Options{})
	cfg := stageConfig()
	cfg.Groups = []model.Group{{Name: "G", Target: "feed", Entries: []string{"x.com"}}}
	cfg.Connections = append(cfg.Connections,
		model.Connection{ID: "feed-a", Type: model.ConnLink, Link: linkA, Subscription: "feed"},
		model.Connection{ID: "feed-b", Type: model.ConnLink, Link: linkB, Subscription: "feed"},
	)
	cfg.Defaults()
	d.cfg = cfg
	assert.True(t, d.subscriptionInUseLocked("feed"), "group target must mark the subscription in use")
	now := time.Now()
	assert.False(t, d.subscriptionDownLocked("feed", now), "unprobed members are not down")
	d.failover.health["feed-a"] = &health{}
	d.failover.health["feed-b"] = &health{}
	d.failover.health["feed-a"].record(false, 0, "timeout", now.Add(-2*time.Minute))
	d.failover.health["feed-b"].record(false, 0, "timeout", now.Add(-2*time.Minute))
	assert.True(t, d.subscriptionDownLocked("feed", now), "sustained failure of all members must report down")
	d.failover.health["feed-b"].record(true, 10*time.Millisecond, "", now)
	assert.False(t, d.subscriptionDownLocked("feed", now), "one responsive member means not down")
}

func TestInvalidRevisionRecoveryViaTick(t *testing.T) {
	var body atomic.Pointer[string]
	invalid := `{"outbounds":[{"type":"shadowtls","tag":"st","server":"st.example","server_port":443,"version":3,"password":"pw"}]}`
	body.Store(&invalid)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(*body.Load()))
	}))
	t.Cleanup(feed.Close)

	dir := t.TempDir()
	d := newMemoryDaemon(t, filepath.Join(dir, "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	cfg := quietConfig(t)
	cfg.Subscriptions = []model.Subscription{{ID: "feed", Name: "Feed", URL: feed.URL, Mode: model.SubscriptionAuto, AutoUpdate: true, RefreshInterval: 600}}
	cfg.DNS.Route = "connection"
	cfg.DNS.Connection = "feed"
	cfg.DNS.Failure = "strict"
	cfg.DNS.Upstreams = []string{"https://dns.example/dns-query"}
	cfg.DNS.Bootstrap = map[string]string{"dns.example": "127.0.0.1"}
	d.cfg = cfg
	ctx := context.Background()

	// The first tick downloads the invalid revision: validation rejects it,
	// and the tick discards it with backoff, keeping the last good config.
	d.subscriptionTick(ctx)
	st := d.subStateLocked("feed")
	require.Nil(t, st.pending, "invalid revision must be discarded by the tick")
	require.NotEmpty(t, st.err, "rejection must be observable and backed off: err=%q retry=%v", st.err, st.nextRetry)
	require.True(t, time.Now().Before(st.nextRetry), "rejection must be observable and backed off: err=%q retry=%v", st.err, st.nextRetry)
	require.Same(t, cfg, d.cfg, "rejected revision replaced the live config")

	// The provider fixes the feed; once the backoff expires, the scheduler
	// must download and apply the valid revision on its own.
	valid := linkA + "\n" + linkB
	body.Store(&valid)
	st.nextRetry = time.Now().Add(-time.Second)
	d.subscriptionTick(ctx)
	require.Nil(t, st.pending, "valid revision must apply after recovery: err=%q", st.err)
	assert.Empty(t, st.err, "recovery left an error")
	assert.Len(t, d.cfg.SubscriptionMembers("feed"), 2, "recovered config members: %v", d.cfg.SubscriptionMembers("feed"))
	saved, err := configstore.Load(filepath.Join(dir, "config.yaml"))
	if assert.NoError(t, err, "recovered config not persisted") {
		assert.Len(t, saved.SubscriptionMembers("feed"), 2, "recovered config not persisted")
	}
}

func TestLateFlowDefersSubscriptionWithoutPublishing(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "config.yaml")
	runner := &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	// Reserve the same port on both DNS transports while choosing the
	// redirect port so an independent UDP :0 cannot select a TCP port in use.
	udp, tcp := listenDNSPair(t)
	cfg := quietConfig(t)
	cfg.DNS.Listen = udp.LocalAddr().String()
	tcp.Close()
	udp.Close()
	cfg.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://feed.example/sub", Mode: model.SubscriptionAuto}}
	cfg, _ = submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	require.NoError(t, d.Apply(ctx, cfg))
	committed := d.live.Load()
	member := cfg.SubscriptionMembers("feed")[0]
	// Apply starts background work that takes d.mu, so hold it for the
	// *Locked calls exactly as production callers do.
	d.mu.Lock()
	for _, id := range cfg.SubscriptionMembers("feed") {
		d.failover.health[id] = &health{}
		d.failover.health[id].record(false, 0, "timeout", time.Now().Add(-2*time.Minute))
	}
	down := d.subscriptionDownLocked("feed", time.Now())
	d.mu.Unlock()
	require.True(t, down, "fixture did not mark all members down")
	_, oldCore, ok := d.eng.Outbound(member)
	require.True(t, ok, "old member is not running")
	file := filepath.Join(d.opt.RuleSetDir, compile.FullClientRuleSetFilename("obsolete"))
	require.NoError(t, os.WriteFile(file, []byte("fixture"), 0o644))
	before, err := configstore.Load(path)
	require.NoError(t, err)
	generation, attempts := d.domainGeneration.Load(), runner.attempts
	pending := &pendingSubscriptionUpdate{servers: parseServers(t, linkB), since: time.Now(), reason: "periodic", revision: "rev"}
	d.mu.Lock()
	st := d.subStateLocked("feed")
	st.pending = pending
	d.mu.Unlock()
	applyPending := func() error {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.applyPendingLocked(ctx, "feed", false)
	}
	client, inbound := net.Pipe()
	defer client.Close()
	defer inbound.Close()
	var flow net.Conn
	readTopology := d.readTopology
	d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
		if flow == nil {
			meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 443)}
			flow = d.stats.RoutedConnection(ctx, inbound, meta, nil, tagOutbound{tag: member})
		}
		return readTopology(cfg)
	}
	require.NoError(t, applyPending())
	require.NotNil(t, flow, "the attempt never reached topology preparation")
	defer flow.Close()
	after, err := configstore.Load(path)
	require.NoError(t, err, "late flow did not preserve the active configuration, core, and staged list")
	require.Equal(t, before, after, "late flow did not preserve the active configuration, core, and staged list")
	require.Same(t, pending, st.pending, "late flow did not preserve the active configuration, core, and staged list")
	require.Same(t, committed, d.live.Load(), "late flow did not preserve the active configuration, core, and staged list")
	require.NoError(t, oldCore.Err(), "late flow did not preserve the active configuration, core, and staged list")
	require.Equal(t, generation, d.domainGeneration.Load(), "deferral republished dependencies or reinstalled interception")
	require.Equal(t, attempts, runner.attempts, "deferral republished dependencies or reinstalled interception")
	_, err = os.Stat(file)
	require.NoError(t, err, "deferral pruned an existing rule file")
	flow.Close()
	require.NoError(t, applyPending(), "idle retry did not activate the staged replacement")
	require.Nil(t, st.pending, "idle retry did not activate the staged replacement")
	require.Error(t, oldCore.Err(), "idle retry did not activate the staged replacement")
	_, err = os.Stat(file)
	require.ErrorIs(t, err, os.ErrNotExist, "successful apply did not prune obsolete rule file")
}
