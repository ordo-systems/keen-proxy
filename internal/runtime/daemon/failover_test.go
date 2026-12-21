package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/sagernet/sing-box/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestManualBackupRestoreFailureStopsAdmission(t *testing.T) {
	d := New(Options{})
	d.cfg = &model.Config{}
	d.subscriptions.subChains = []compile.SubscriptionChain{{
		ID: "feed", Tag: "subscription-feed", Mode: model.SubscriptionManual,
		Selected: "primary", Members: []string{"other", "primary", "backup"},
		ManualOrder: []string{"primary", "backup"},
	}}
	d.failover.setActiveLocked("feed", "backup")
	err := d.reselectBeforeAdmission(func(group, tag string) bool {
		require.Equal(t, "subscription-feed", group)
		require.Equal(t, "backup", tag)
		return false
	})
	require.ErrorContains(t, err, "feed", "missing selection failure")
	require.ErrorContains(t, err, "backup", "missing selection failure")
	require.Equal(t, "backup", d.failover.activeLocked("feed"), "published unconfirmed selection")
}

func TestPick(t *testing.T) {
	const down, up = time.Minute, 2 * time.Minute
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	chain := []string{"fi", "nl", "de"}
	hs := map[string]*health{}
	set := func(id string, ok bool, at time.Time) {
		if hs[id] == nil {
			hs[id] = &health{}
		}
		hs[id].record(ok, 0, map[bool]string{false: "timeout"}[ok], at)
	}
	at := func(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }
	steps := []struct {
		name string
		sec  int
		fi   bool
		nl   bool
		de   bool
		cur  string
		want string
	}{
		{"all healthy — primary", 0, true, true, true, "fi", "fi"},
		{"primary became unavailable — keep waiting", 15, false, true, true, "fi", "fi"},
		{"unavailable for 45 s — keep waiting", 60, false, true, true, "fi", "fi"},
		{"unavailable for a minute — use fallback", 75, false, true, true, "fi", "nl"},
		{"primary recovered — wait before returning", 90, true, true, true, "nl", "nl"},
		{"brief failure — reset timer", 120, false, true, true, "nl", "nl"},
		{"healthy for 2 minutes — return", 300, true, true, true, "nl", "nl"},
	}
	for _, s := range steps {
		set("fi", s.fi, at(s.sec))
		set("nl", s.nl, at(s.sec))
		set("de", s.de, at(s.sec))
		assert.Equal(t, s.want, pick(chain, s.cur, hs, at(s.sec), down, up), "%s", s.name)
	}
	// fi has responded since 300 s; return after two minutes.
	set("fi", true, at(420))
	assert.Equal(t, "fi", pick(chain, "nl", hs, at(420), down, up), "return to primary")

	// Nested fallback: fi and nl are down, so use de.
	hs = map[string]*health{}
	set("fi", false, at(0))
	set("nl", false, at(0))
	set("de", true, at(0))
	assert.Equal(t, "de", pick(chain, "fi", hs, at(60), down, up), "fi and nl unavailable")
	// While on de, nl failed later than fi, but fi recovered; return to fi.
	set("fi", true, at(60))
	assert.Equal(t, "fi", pick(chain, "de", hs, at(180), down, up), "return past lower priority")
	// When active is down, a recently recovered higher-priority member is usable immediately.
	hs = map[string]*health{}
	set("fi", true, at(0))
	set("nl", false, at(0))
	set("de", false, at(0))
	assert.Equal(t, "fi", pick(chain, "nl", hs, at(60), down, up), "active is down, fi healthy")
	// Keep the current selection when no member responds.
	set("fi", false, at(0))
	assert.Equal(t, "nl", pick(chain, "nl", hs, at(120), down, up), "all down")
	// A terminal direct fallback is always considered available.
	assert.Equal(t, "direct", pick([]string{"fi", "nl", "direct"}, "nl", hs, at(120), down, up), "last fallback direct")
	// An untested primary is considered available.
	assert.Equal(t, "fi", pick(chain, "fi", map[string]*health{}, at(0), down, up), "before first probe")
}

func TestProbeMembersIncludesConnectionsWithoutFallback(t *testing.T) {
	cfg := &model.Config{
		Connections: []model.Connection{
			{ID: "wg"},
			{ID: "disabled", Disabled: true},
			{ID: "tt"},
			{ID: "paused", Subscription: "off"},
			{ID: "backup"},
		},
		Subscriptions: []model.Subscription{{ID: "off", Disabled: true}},
	}
	got := probeMembers(cfg)
	require.Equal(t, []string{"wg", "tt", "backup"}, got, "not all enabled profiles are probed or disabled exclusions leaked")
}

func TestFailoverKeepsDirectSourceAcrossSelectionAndRestart(t *testing.T) {
	cfg, err := model.Parse([]byte(`
connections:
  - {id: vpn, type: link, link: "socks5://203.0.113.1:1080", fallback: direct}
networks:
  - {name: First, cidr: 198.51.100.0/25, mode: full, target: vpn, direct_source_ipv4: 192.0.2.78}
  - {name: Second, cidr: 198.51.100.128/25, mode: full, target: vpn, direct_source_ipv4: 192.0.2.79}
`))
	require.NoError(t, err)
	out, err := compile.Compile(compile.Input{Config: cfg})
	require.NoError(t, err)
	require.Len(t, out.Failover, 1, "want one failover chain with two bound policy selectors: %+v", out.Failover)
	require.Len(t, out.Failover[0].BoundDirect, 2, "want one failover chain with two bound policy selectors: %+v", out.Failover)
	fc := out.Failover[0]
	// Exercise the real compiled selectors without opening transparent listeners.
	var core map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(out.SingBox, &core))
	delete(core, "inbounds")
	delete(core, "route")
	raw, err := json.Marshal(core)
	require.NoError(t, err)
	d := New(Options{})
	t.Cleanup(func() { _ = d.eng.Close() })
	d.cfg = cfg
	d.failover.setChainsLocked(out.Failover)
	start := func() {
		t.Helper()
		_, err := d.eng.Apply(raw)
		require.NoError(t, err)
	}
	assertSelected := func(t *testing.T, member string) {
		t.Helper()
		read := func(group, want string) {
			t.Helper()
			o, _, ok := d.eng.Outbound(group)
			require.True(t, ok, "no selector %q", group)
			assert.Equal(t, want, o.(adapter.OutboundGroup).Selected("tcp").Tag(), "selector %q", group)
		}
		read(fc.Tag, member)
		for _, variant := range fc.BoundDirect {
			want := member
			if member == model.TargetDirect {
				want = variant.Direct
			}
			read(variant.Tag, want)
		}
	}
	start()
	assertSelected(t, "vpn")
	now := time.Now()
	d.failover.health["vpn"] = &health{}
	d.failover.health["vpn"].record(false, 0, "test failure", now.Add(-time.Hour))
	d.switchLocked(now)
	assertSelected(t, model.TargetDirect)
	assert.Equal(t, model.TargetDirect, d.failover.activeLocked(fc.ID), "failover status should expose logical Direct")
	require.NoError(t, d.eng.Close())
	restarted, err := d.applyCoreLocked(context.Background(), raw)
	require.NoError(t, err, "core did not restart: restarted=%v", restarted)
	require.True(t, restarted, "core did not restart")
	assertSelected(t, model.TargetDirect)
	d.failover.healthLocked("vpn").record(true, 0, "", now)
	d.switchLocked(now.Add(time.Hour))
	assertSelected(t, "vpn")

	for _, failed := range []string{fc.BoundDirect[1].Tag, fc.Tag} {
		t.Run("rollback after "+failed, func(t *testing.T) {
			// Start at Direct, then make the designated selector unable to
			// return to the VPN. The other selectors are fully functional.
			var graph struct {
				Log       json.RawMessage  `json:"log"`
				Outbounds []map[string]any `json:"outbounds"`
			}
			require.NoError(t, json.Unmarshal(raw, &graph))
			for _, o := range graph.Outbounds {
				if o["type"] != "selector" {
					continue
				}
				members := o["outbounds"].([]any)
				o["default"] = members[1]
				if o["tag"] == failed {
					o["outbounds"] = members[1:]
				}
			}
			broken, err := json.Marshal(graph)
			require.NoError(t, err)
			_, err = d.eng.Apply(broken)
			require.NoError(t, err)
			d.failover.setActiveLocked(fc.ID, model.TargetDirect)
			assertSelected(t, model.TargetDirect)
			d.switchLocked(now.Add(time.Hour))
			assertSelected(t, model.TargetDirect)
			require.Equal(t, model.TargetDirect, d.failover.activeLocked(fc.ID), "failed transition advanced active member")
			assert.Empty(t, d.Status(t.Context()).Failover[fc.ID].Error, "successful rollback reported degraded status")
		})
	}

	t.Run("restore failure does not admit a fresh core", func(t *testing.T) {
		var graph struct {
			Log       json.RawMessage  `json:"log"`
			Outbounds []map[string]any `json:"outbounds"`
		}
		require.NoError(t, json.Unmarshal(raw, &graph))
		for _, o := range graph.Outbounds {
			if o["tag"] == fc.BoundDirect[1].Tag {
				o["outbounds"] = []string{"vpn"}
			}
		}
		broken, err := json.Marshal(graph)
		require.NoError(t, err)
		d.failover.setActiveLocked(fc.ID, model.TargetDirect)
		restarted, err := d.applyCoreLocked(context.Background(), broken)
		assert.ErrorContains(t, err, "selector", "failed restore admitted a generation: restarted=%v", restarted)
		assert.False(t, restarted, "failed restore admitted a generation")
		assert.True(t, d.eng.Generation() == (engine.Generation{}), "failed restore admitted a generation")
		assert.Equal(t, model.TargetDirect, d.failover.activeLocked(fc.ID), "failed restore overwrote previous active member")
		restarted, err = d.applyCoreLocked(context.Background(), raw)
		require.NoError(t, err, "healthy graph was not restored: restarted=%v", restarted)
		require.True(t, restarted, "healthy graph was not restored")
		assertSelected(t, model.TargetDirect)
	})
	t.Run("unchanged core keeps already active bound selections", func(t *testing.T) {
		d.failover.setActiveLocked(fc.ID, model.TargetDirect)
		d.reselectWith(func(group, tag string) bool {
			assert.Failf(t, "unchanged failover unexpectedly selected", "%q on %q", tag, group)
			return false
		})
		assert.Equal(t, model.TargetDirect, d.failover.activeLocked(fc.ID), "unchanged Apply lost active Direct")
	})
}

func TestSelectFailoverReportsFailedRollback(t *testing.T) {
	fc := compile.FailoverChain{Tag: "shared", BoundDirect: []compile.BoundDirectSelector{
		{Tag: "first", Direct: "first-direct"}, {Tag: "second", Direct: "second-direct"},
	}}
	state := map[string]string{"first": "first-direct", "second": "second-direct", "shared": model.TargetDirect}
	err := selectFailover(func(group, tag string) bool {
		if group == "shared" || (group == "first" && tag == "first-direct") {
			return false
		}
		state[group] = tag
		return true
	}, fc, model.TargetDirect, "vpn")
	require.ErrorContains(t, err, `cannot restore selector "first"`, "rollback failure was not reported")
	require.Equal(t, "second-direct", state["second"], "rollback failure should not prevent restoring other selectors: %v", state)
	require.Equal(t, model.TargetDirect, state["shared"], "rollback failure should not prevent restoring other selectors: %v", state)
}

func TestFailoverRollbackDegraded(t *testing.T) {
	const raw = `{"log":{"disabled":true},"outbounds":[
		{"type":"direct","tag":"direct"},
		{"type":"direct","tag":"first-direct"},
		{"type":"direct","tag":"second-direct"},
		{"type":"direct","tag":"vpn"},
		{"type":"direct","tag":"backup"},
		{"type":"selector","tag":"first","outbounds":["first-direct","vpn","backup"]},
		{"type":"selector","tag":"second","outbounds":["second-direct","vpn","backup"]},
		{"type":"selector","tag":"shared","outbounds":["direct","vpn"]}
	]}`
	setup := func(t *testing.T, graph, active string, variants []compile.BoundDirectSelector) *Daemon {
		t.Helper()
		d := New(Options{})
		t.Cleanup(func() { _ = d.eng.Close() })
		d.cfg = &model.Config{
			Connections: []model.Connection{{ID: "vpn"}, {ID: "backup"}},
			Failover:    model.Failover{DownAfter: 1, UpAfter: 1},
		}
		d.failover.setChainsLocked([]compile.FailoverChain{{
			ID: "vpn", Tag: "shared", Chain: []string{"vpn", "backup", "direct"}, BoundDirect: variants,
		}})
		d.failover.setActiveLocked("vpn", active)
		_, err := d.eng.Apply([]byte(graph))
		require.NoError(t, err)
		return d
	}
	check := func(t *testing.T, d *Daemon, active string, degraded bool, want ...string) {
		t.Helper()
		for i, group := range []string{"first", "second", "shared"} {
			o, _, ok := d.eng.Outbound(group)
			require.True(t, ok, "no selector %q", group)
			assert.Equal(t, want[i], o.(adapter.OutboundGroup).Selected("tcp").Tag(), "selector %q", group)
		}
		status, err := json.Marshal(d.Status(t.Context()).Failover["vpn"])
		require.NoError(t, err)
		var info map[string]any
		require.NoError(t, json.Unmarshal(status, &info))
		message, _ := info["error"].(string)
		assert.Equal(t, active, info["active"], "status = %s", status)
		assert.Equal(t, degraded, message != "", "status = %s", status)
	}
	now := time.Now()
	t.Run("unchanged logical Direct", func(t *testing.T) {
		// Staged policy metadata does not match the live selectors: both
		// bound changes succeed, the shared change and both rollbacks fail.
		variants := []compile.BoundDirectSelector{{Tag: "first", Direct: "stale-first"}, {Tag: "second", Direct: "stale-second"}}
		graph := strings.Replace(raw, `["direct","vpn"]`, `["direct"]`, 1)
		d := setup(t, graph, "direct", variants)
		d.failover.health["vpn"] = &health{}
		d.failover.health["vpn"].record(true, 0, "", now.Add(-time.Hour))
		d.switchLocked(now)
		check(t, d, "direct", true, "vpn", "vpn", "direct")

		// A later probe keeps current Direct. Even while the first selector
		// cannot be repaired, the retry must restore the second selector.
		d.failover.healthLocked("vpn").record(false, 0, "test failure", now)
		variants[1].Direct = "second-direct"
		d.switchLocked(now)
		check(t, d, "direct", true, "vpn", "second-direct", "direct")
		variants[0].Direct = "first-direct"
		d.switchLocked(now)
		check(t, d, "direct", false, "first-direct", "second-direct", "direct")
	})
	t.Run("protected DNS recovery", func(t *testing.T) {
		variants := []compile.BoundDirectSelector{{Tag: "first", Direct: "first-direct"}, {Tag: "second", Direct: "second-direct"}}
		graph := strings.Replace(raw, `["first-direct","vpn","backup"]`, `["first-direct","backup"]`, 1)
		d := setup(t, graph, "vpn", variants)
		for _, group := range []string{"second", "shared"} {
			require.True(t, d.eng.Select(group, "vpn"), "could not initialize selector %q", group)
		}
		d.cfg.DNS = model.DNS{Route: "connection", Connection: "vpn"}
		results := map[string]probeResult{
			"vpn": {recovery: recoveryFailed}, "backup": {recovery: recoveryReached},
		}
		d.switchDNSRecoveryLocked(results, now)
		d.switchDNSRecoveryLocked(results, now.Add(time.Second))
		check(t, d, "vpn", true, "backup", "vpn", "vpn")

		d.reselectLocked() // Same core: reselection must not clear the fault.
		check(t, d, "vpn", true, "backup", "vpn", "vpn")
		require.True(t, d.eng.Select("second", "backup"), "could not simulate another divergent selector")
		// During another inconclusive DNS cycle, retry the held VPN choice
		// without waiting for a candidate or choosing Direct.
		d.switchDNSRecoveryLocked(nil, now.Add(2*time.Second))
		check(t, d, "vpn", true, "backup", "vpn", "vpn")
		restarted, err := d.applyCoreLocked(t.Context(), []byte(raw))
		require.NoError(t, err, "healthy replacement: restarted=%v", restarted)
		require.True(t, restarted, "healthy replacement")
		check(t, d, "vpn", false, "vpn", "vpn", "vpn")
	})
}

func TestHealthVisibleWithoutFailoverChain(t *testing.T) {
	d := New(Options{})
	d.cfg = &model.Config{Connections: []model.Connection{{ID: "tt"}}}
	d.failover.health["tt"] = &health{}
	d.failover.health["tt"].record(false, 0, "timeout", time.Now())
	_, hs := d.failoverInfoLocked()
	h, ok := hs["tt"]
	require.True(t, ok, "missing standalone profile health: %v", hs)
	require.False(t, h.OK, "missing standalone profile health: %v", hs)
	require.Equal(t, "timeout", h.Error, "missing standalone profile health: %v", hs)
}

func TestFailoverCyclePublishesEligibleHealth(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	since := now.Add(-time.Minute)
	lastCheck := now.Add(-time.Second)
	old := &health{known: true, ok: true, since: since, checked: lastCheck, latency: 12 * time.Millisecond}
	disabled := &health{known: true, ok: true, since: since, checked: lastCheck}
	d := Daemon{
		cfg: &model.Config{Connections: []model.Connection{
			{ID: "previous"}, {ID: "new"}, {ID: "unprobed"}, {ID: "disabled", Disabled: true},
		}},
		failover: failoverRuntime{
			health:      map[string]*health{"previous": old, "disabled": disabled},
			dnsRecovery: dnsRecovery{active: "stale", since: since},
		},
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.commitProbeResultsLocked(map[string]probeResult{
		"previous": {unknown: true, err: errors.New("inconclusive")},
		"new":      {latency: 8 * time.Millisecond},
		"disabled": {err: errors.New("must not publish")},
		"removed":  {err: errors.New("must not publish")},
	}, "", now)

	_, status := d.failoverInfoLocked()
	assert.NotContains(t, status, "unprobed", "unprobed connection gained status: %+v", status)
	assert.Len(t, status, 3, "status: %+v", status)
	prev := status["previous"]
	assert.True(t, prev.OK, "inconclusive cycle overwrote confirmed health: %+v", prev)
	assert.True(t, prev.Unknown, "inconclusive cycle lost unknown flag: %+v", prev)
	assert.Equal(t, since, prev.Since, "inconclusive cycle overwrote since: %+v", prev)
	assert.Equal(t, lastCheck, prev.Checked, "inconclusive cycle overwrote checked: %+v", prev)
	assert.Equal(t, int64(12), prev.Latency, "inconclusive cycle overwrote latency: %+v", prev)
	assert.Empty(t, prev.Error, "inconclusive cycle overwrote error: %+v", prev)
	assert.Equal(t, "inconclusive", prev.ProbeError, "inconclusive cycle lost diagnostic: %+v", prev)
	assert.Equal(t, now, prev.ProbeChecked, "inconclusive cycle lost probe timestamp: %+v", prev)
	added := status["new"]
	assert.True(t, added.OK, "new confirmed health was not published: %+v", added)
	assert.False(t, added.Unknown, "new confirmed health was not published: %+v", added)
	assert.Equal(t, now, added.Since, "new confirmed health was not published: %+v", added)
	assert.Equal(t, now, added.Checked, "new confirmed health was not published: %+v", added)
	assert.Equal(t, int64(8), added.Latency, "new confirmed health was not published: %+v", added)
	assert.Same(t, old, d.failover.healthLocked("previous"), "cycle replaced existing health")
	assert.Same(t, disabled, d.failover.healthLocked("disabled"), "cycle replaced disabled health")
	assert.Equal(t, lastCheck, disabled.checked, "cycle updated disabled health")
	assert.Len(t, d.failover.health, 3, "cycle admitted an ineligible connection")
	assert.Nil(t, d.failover.healthLocked("removed"), "cycle admitted removed connection")
	assert.Nil(t, d.failover.healthLocked("unprobed"), "cycle admitted unprobed connection")
	assert.Equal(t, dnsRecovery{}, d.failover.dnsRecovery, "normal cycle with no eligible DNS recovery chain retained a stale timer")
}

func commitRecoveryFixture(revision string, stale time.Time) *Daemon {
	return &Daemon{
		cfg: &model.Config{
			Revision: revision,
			DNS:      model.DNS{Route: "connection", Connection: "a"},
			Failover: model.Failover{DownAfter: 60, UpAfter: 120},
			Connections: []model.Connection{
				{ID: "a"}, {ID: "feed-on", Subscription: "on"}, {ID: "feed-off", Subscription: "off"},
			},
			Subscriptions: []model.Subscription{{ID: "on"}, {ID: "off", Disabled: true}},
		},
		failover: failoverRuntime{
			chains:      []compile.FailoverChain{{ID: "a", Tag: "fallback-a", Chain: []string{"a", "feed-on"}}},
			active:      map[string]string{"a": "a"},
			health:      map[string]*health{},
			allDown:     map[string]bool{},
			dnsRecovery: dnsRecovery{active: "stale", since: stale},
		},
	}
}

func TestFailoverCycleCommitRecoveryEvidence(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	stale := now.Add(-time.Minute)
	filtered := map[string]probeResult{
		"a":        {err: errors.New("dial failed")},
		"feed-off": {unknown: true, err: errors.New("disabled feed"), recovery: recoveryReached},
		"removed":  {unknown: true, err: errors.New("removed"), recovery: recoveryFailed},
	}
	for _, tt := range []struct {
		name, current, probe string
		results              map[string]probeResult
		wantHealth           int
		validMembers         bool
	}{
		{"changed_revision_filters", "runtime:2", "runtime:1", filtered, 1, false},
		{"empty_probe_against_known", "runtime:2", "", filtered, 1, false},
		{"matching_revision_eligible_control", "runtime:3", "runtime:3", map[string]probeResult{
			"a": {err: errors.New("dial failed")}, "feed-on": {latency: 4 * time.Millisecond},
		}, 2, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := commitRecoveryFixture(tt.current, stale)
			if tt.validMembers {
				members := probeMembers(d.cfg)
				require.Len(t, tt.results, len(members), "control results = %v, probeMembers = %v", tt.results, members)
				for _, id := range members {
					require.Contains(t, tt.results, id, "control result missing probe member %q", id)
				}
			}
			d.mu.Lock()
			d.commitProbeResultsLocked(tt.results, tt.probe, now)
			d.mu.Unlock()

			assert.Equal(t, dnsRecovery{active: "a", since: now}, d.failover.dnsRecovery, "want normal active failure")
			assert.Len(t, d.failover.health, tt.wantHealth, "health = %+v", d.failover.health)
			if h := d.failover.healthLocked("a"); assert.NotNil(t, h, "health = %+v", d.failover.health) {
				assert.True(t, h.known)
				assert.False(t, h.ok)
				assert.Equal(t, now, h.checked)
			}
			assert.Nil(t, d.failover.healthLocked("feed-off"), "ineligible recovery evidence published health: %+v", d.failover.health)
			assert.Nil(t, d.failover.healthLocked("removed"), "ineligible recovery evidence published health: %+v", d.failover.health)
			if tt.validMembers {
				assert.NotNil(t, d.failover.healthLocked("feed-on"), "eligible feed control was not published")
			}
		})
	}
}

func TestFailoverReconciliationWithoutLiveCore(t *testing.T) {
	// Deliberately leave the engine unstarted: it has no live selectors to
	// accept a repair. An unsuccessful retry must retain the fault and choice.
	d := Daemon{
		cfg: &model.Config{},
		failover: failoverRuntime{
			chains: []compile.FailoverChain{{
				ID: "primary", Tag: "shared", Chain: []string{"primary", "direct"},
				BoundDirect: []compile.BoundDirectSelector{{Tag: "bound", Direct: "bound-direct"}},
			}},
			active:         map[string]string{"primary": "direct"},
			failoverErrors: map[string]error{"primary": errors.New("pending selector repair")},
		},
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reconcileFailoverLocked()
	status, _ := d.failoverInfoLocked()
	got := status["primary"]
	assert.Equal(t, "direct", got.Active, "failover status after rejected repair")
	assert.Equal(t, "pending selector repair", got.Error, "failover status after rejected repair")
}

func TestReselectWithRegression(t *testing.T) {
	firstProbe := &health{known: true, ok: true}
	failedProbe := &health{known: true}
	rollbackFault := errors.New("previous selector rollback")
	for _, reject := range []bool{false, true} {
		name := "committed selectors permit pruning"
		if reject {
			name = "subscription rejection stops before later selectors or pruning"
		}
		t.Run(name, func(t *testing.T) {
			d := &Daemon{
				cfg: &model.Config{
					Connections: []model.Connection{
						{ID: "a1"}, {ID: "a2"}, {ID: "disabled", Disabled: true},
						{ID: "feed-off-member", Subscription: "feed-off"}, {ID: "f-default", Subscription: "feed"},
						{ID: "m1", Subscription: "manual"}, {ID: "m2", Subscription: "manual"},
					},
					Subscriptions: []model.Subscription{{ID: "feed"}, {ID: "manual"}, {ID: "feed-off", Disabled: true}},
				},
				failover: failoverRuntime{
					chains: []compile.FailoverChain{
						{ID: "a1", Tag: "one", Chain: []string{"a1", "a2"}},
						{ID: "b1", Tag: "bound", Chain: []string{"b1", model.TargetDirect},
							BoundDirect: []compile.BoundDirectSelector{{Tag: "bound-source", Direct: "direct-source"}}},
						{ID: "c1", Tag: "three", Chain: []string{"c1", "c2"}},
						{ID: "d1", Tag: "default", Chain: []string{"d1", "d2"}},
						{ID: "e1", Tag: "unbound-rejected", Chain: []string{"e1", "e2"}},
					},
					active: map[string]string{
						"a1": "a2", "b1": model.TargetDirect, "c1": "withdrawn", "d1": "d1", "e1": "e2",
						"manual": "m2", "feed": "f-disabled-for-failover", "auto": "withdrawn", "keep-auto": "v2", "gone": "old-exit",
					},
					allDown: map[string]bool{"a1": true, "b1": true, "c1": true, "d1": true, "e1": true, "gone": true},
					health: map[string]*health{
						"a1": firstProbe, "f-default": firstProbe, "disabled": {}, "feed-off-member": {}, "withdrawn": {},
						"m1": firstProbe, "m2": failedProbe,
					},
					failoverErrors: map[string]error{"b1": rollbackFault},
				},
				subscriptions: subscriptionRuntime{
					subChains: []compile.SubscriptionChain{
						{ID: "manual", Tag: "manual-keep", Mode: model.SubscriptionManual, Selected: "m1",
							Members: []string{"m0", "m1", "m2"}, ManualOrder: []string{"m1", "m2"}},
						{ID: "feed", Tag: "manual-default", Mode: model.SubscriptionManual, Selected: "f-default",
							Members: []string{"f-disabled-for-failover", "f-default"}, ManualOrder: []string{"f-default"}},
						{ID: "auto", Tag: "auto-reset", Mode: model.SubscriptionAuto, Members: []string{"u1", "u2"}},
						{ID: "keep-auto", Tag: "auto-keep", Mode: model.SubscriptionAuto, Members: []string{"v1", "v2"}},
					},
				},
			}
			originalHealth := maps.Clone(d.failover.health)
			var calls [][2]string
			d.mu.Lock()
			defer d.mu.Unlock()
			err := d.reselectWith(func(group, member string) bool {
				if d.mu.TryLock() {
					d.mu.Unlock()
					assert.Fail(t, "selector restore ran outside the caller's lock")
				}
				calls = append(calls, [2]string{group, member})
				return group != "unbound-rejected" && (!reject || group != "manual-default")
			})

			wantCalls := [][2]string{
				{"one", "a2"}, {"unbound-rejected", "e2"}, {"manual-keep", "m2"}, {"manual-default", "f-default"},
			}
			wantActive := map[string]string{
				"a1": "a2", "b1": model.TargetDirect, "c1": "c1", "d1": "d1", "e1": "e1",
				"manual": "m2", "feed": "f-default", "auto": "u1", "keep-auto": "v2",
			}
			wantDown := map[string]bool{"a1": true, "b1": true, "d1": true, "e1": true}
			wantHealth := map[string]*health{"a1": firstProbe, "f-default": firstProbe, "m1": firstProbe, "m2": failedProbe}
			if reject {
				assert.ErrorContains(t, err, `"feed"`, "want the rejected subscription and member")
				assert.ErrorContains(t, err, `"f-default"`, "want the rejected subscription and member")
				wantActive["feed"], wantActive["auto"], wantActive["gone"] = "f-disabled-for-failover", "withdrawn", "old-exit"
				wantDown["gone"] = true
				wantHealth = originalHealth
			} else {
				assert.NoError(t, err, "want a committed selection")
				wantCalls = append(wantCalls, [2]string{"auto-reset", "u1"}, [2]string{"auto-keep", "v2"})
			}
			assert.Equal(t, wantCalls, calls, "selector calls")
			assert.Equal(t, wantActive, d.failover.active, "active")
			assert.Equal(t, wantDown, d.failover.allDown, "all-down")
			assert.Len(t, d.failover.health, len(wantHealth), "probe state was lost or pruned at the wrong stage: %v", d.failover.health)
			for k, want := range wantHealth {
				assert.Same(t, want, d.failover.health[k], "probe state for %s", k)
			}
			assert.True(t, firstProbe.known, "retained a1 = %+v", firstProbe)
			assert.True(t, firstProbe.ok, "retained a1 = %+v", firstProbe)
			assert.Len(t, d.failover.failoverErrors, 1, "unchanged generation lost its pending selector repair: %v", d.failover.failoverErrors)
			assert.Same(t, rollbackFault, d.failover.failoverErrors["b1"], "unchanged generation lost its pending selector repair")
		})
	}
}

func TestDNSRecoveryChainRegression(t *testing.T) {
	for _, tc := range []struct {
		name, route, target, active           string
		pending, rollback, noConfig, disabled bool
		wantTag                               string
		wantOrder, wantFull, wantManualOrder  []string
	}{
		{name: "implicit regular primary", route: "connection", target: "a", wantTag: "fallback-a",
			wantOrder: []string{"a", "b", "c", model.TargetDirect}, wantFull: []string{"a", "b", "c", model.TargetDirect}},
		{name: "regular backup can only go down the chain", route: "connection", target: "a", active: "b", wantTag: "fallback-a",
			wantOrder: []string{"b", "c", model.TargetDirect}, wantFull: []string{"a", "b", "c", model.TargetDirect}},
		{name: "regular chain with one fallback", route: "connection", target: "other", active: "b", wantTag: "other-chain",
			wantOrder: []string{"b", "c"}, wantFull: []string{"b", "c"}},
		{name: "non-VPN Direct", route: "connection", target: "a", active: model.TargetDirect},
		{name: "non-VPN Block", route: "connection", target: "blocked", active: model.TargetBlock},
		{name: "active not in regular chain", route: "connection", target: "a", active: "outside"},
		{name: "regular chain has no fallback", route: "connection", target: "solo", active: "solo"},
		{name: "manual primary does not include unordered feed members", route: "connection", target: "feed", active: "m1",
			wantTag: "manual-feed", wantOrder: []string{"m1", "m2", "m3"}, wantFull: []string{"m1", "m2", "m3"}},
		{name: "manual backup can go up the chain", route: "connection", target: "feed", active: "m3",
			wantTag: "manual-feed", wantOrder: []string{"m3", "m1", "m2"}, wantFull: []string{"m3", "m1", "m2"},
			wantManualOrder: []string{"m1", "m2", "m3"}},
		{name: "manual recovery from the first backup", route: "connection", target: "feed", active: "m2",
			wantTag: "manual-feed", wantOrder: []string{"m2", "m1", "m3"}, wantFull: []string{"m2", "m1", "m3"}},
		{name: "manual order with one fallback", route: "connection", target: "other-feed", active: "p1",
			wantTag: "other-feed", wantOrder: []string{"p1", "p2"}, wantFull: []string{"p1", "p2"}},
		{name: "manual recovery from the only backup", route: "connection", target: "other-feed", active: "p2",
			wantTag: "other-feed", wantOrder: []string{"p2", "p1"}, wantFull: []string{"p2", "p1"},
			wantManualOrder: []string{"p1", "p2"}},
		{name: "manual active is not inferred", route: "connection", target: "feed"},
		{name: "manual active outside the manual order", route: "connection", target: "feed", active: "outside"},
		{name: "disabled active member", route: "connection", target: "feed", active: "m2", disabled: true},
		{name: "auto subscription cannot recover", route: "connection", target: "auto", active: "outside"},
		{name: "different DNS route", route: "direct", target: "a", active: "a"},
		{name: "dependencies not committed", route: "connection", target: "a", active: "a", pending: true},
		{name: "rollback pending", route: "connection", target: "a", active: "a", rollback: true},
		{name: "no live config", route: "connection", target: "a", active: "a", noConfig: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Daemon{
				cfg: &model.Config{DNS: model.DNS{Route: tc.route, Connection: tc.target}, Connections: []model.Connection{
					{ID: "a"}, {ID: "b"}, {ID: "c"}, {ID: "solo"},
					{ID: "m1", Subscription: "feed"}, {ID: "m2", Subscription: "feed", Disabled: tc.disabled},
					{ID: "m3", Subscription: "feed"}, {ID: "outside", Subscription: "feed"},
					{ID: "p1", Subscription: "other-feed"}, {ID: "p2", Subscription: "other-feed"},
				}},
				failover: failoverRuntime{
					chains: []compile.FailoverChain{
						{ID: "other", Tag: "other-chain", Chain: []string{"b", "c"}},
						{ID: "a", Tag: "fallback-a", Chain: []string{"a", "b", "c", model.TargetDirect},
							BoundDirect: []compile.BoundDirectSelector{{Tag: "src-a", Direct: "src-direct"}}},
						{ID: "solo", Tag: "no-backup", Chain: []string{"solo"}},
						{ID: "blocked", Tag: "fallback-blocked", Chain: []string{model.TargetBlock, model.TargetDirect}},
					},
					active: map[string]string{"other": "b", "other-feed": "p1"},
				},
				subscriptions: subscriptionRuntime{
					subChains: []compile.SubscriptionChain{
						{ID: "other-feed", Tag: "other-feed", Mode: model.SubscriptionManual,
							Members: []string{"p1", "p2"}, ManualOrder: []string{"p1", "p2"}},
						{ID: "feed", Tag: "manual-feed", Mode: model.SubscriptionManual,
							Members: []string{"outside", "m1", "m2", "m3"}, ManualOrder: []string{"m1", "m2", "m3"}},
						{ID: "auto", Tag: "auto-feed", Mode: model.SubscriptionAuto, Members: []string{"outside", "m1"}},
					},
				},
				interceptionRuntime: interceptionRuntime{dependenciesPending: tc.pending},
			}
			d.failover.setActiveLocked(tc.target, tc.active)
			if tc.rollback {
				d.apply.rollbackPending = &model.Config{}
			}
			if tc.noConfig {
				d.cfg = nil
			}
			d.mu.Lock()
			defer d.mu.Unlock()
			fc, chain := d.dnsRecoveryChainLocked()
			want := compile.FailoverChain{}
			if tc.wantTag != "" {
				want = compile.FailoverChain{ID: tc.target, Tag: tc.wantTag, Chain: tc.wantFull}
				if tc.wantTag == "fallback-a" {
					want.BoundDirect = []compile.BoundDirectSelector{{Tag: "src-a", Direct: "src-direct"}}
				}
			}
			require.Equal(t, want, fc, "recovery selector")
			require.Equal(t, tc.wantOrder, chain, "recovery order")
			if tc.wantManualOrder != nil {
				chain[0] = "probe-local"
				for _, sc := range d.subscriptions.subChains {
					if sc.ID == tc.target {
						assert.Equal(t, tc.wantManualOrder, sc.ManualOrder, "configured manual order after recovery")
					}
				}
			}
		})
	}

	t.Run("stale probe cannot use retained DNS cache", func(t *testing.T) {
		resolver := new(dnsfront.Server)
		ip := netip.MustParseAddr("192.0.2.77")
		d := &Daemon{
			cfg: &model.Config{DNS: model.DNS{Route: "connection", Connection: "a"},
				Connections: []model.Connection{{ID: "a"}, {ID: "b"}, {ID: "c"}, {ID: "d", Disabled: true}}},
			interceptionRuntime: interceptionRuntime{dns: resolver},
			failover: failoverRuntime{
				probeTargetGeneration: 1,
				probeAddr:             probeAddress{name: "probe.example.", ip: ip, resolver: resolver},
				chains: []compile.FailoverChain{{
					ID: "a", Tag: "fallback-a", Chain: []string{"a", "b", "d", "c", model.TargetDirect},
				}},
			},
		}
		old := probeTarget{host: "probe.example", addr: probeAddress{resolver: resolver}, generation: 1}
		probed := []string{"c", "a", model.TargetDirect, "outside", "b", "d"}
		ready := make(chan struct{})
		done := make(chan bool, 1)
		d.mu.Lock()
		go func() {
			close(ready)
			got, members := d.recoveryProbeTarget(old, probed)
			done <- got == old && members == nil
		}()
		<-ready
		// Invalidate the cycle without replacing the resolver or retained address.
		d.failover.probeTargetGeneration = 2
		d.mu.Unlock()
		assert.True(t, <-done, "old probe was offered recovery using the current generation")
		fresh := old
		fresh.generation = 2
		want := fresh
		want.recovery, want.addr.ip = true, ip
		got, members := d.recoveryProbeTarget(fresh, probed)
		assert.True(t, got == want, "current probe recovery = %+v, want %+v", got, want)
		assert.Equal(t, []string{"a", "b", "c"}, members, "current probe recovery members")
	})
}

func TestFailoverSwitchReportsAllDownOnce(t *testing.T) {
	exerciseFailoverAllDownNotice(t, nil)
}

func exerciseFailoverAllDownNotice(t *testing.T, install func(*Daemon) func()) {
	t.Helper()
	now := time.Unix(1_700_000_000, 0)
	audit := journal.New(journal.Options{Memory: 10})
	d := Daemon{
		cfg: &model.Config{
			Failover:    model.Failover{DownAfter: 3},
			Connections: []model.Connection{{ID: "primary", Name: "Primary exit"}, {ID: "backup", Name: "Backup exit"}},
		},
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		journals: journal.Set{journal.Audit: audit},
		failover: failoverRuntime{
			chains: []compile.FailoverChain{
				{ID: "primary", Tag: "shared", Chain: []string{"primary", "backup"}},
				{ID: "local", Tag: "local", Chain: []string{"direct"}},
			},
			active:  map[string]string{"local": "direct"},
			allDown: map[string]bool{},
			health: map[string]*health{
				"primary": {known: true, since: now},
				"backup":  {known: true, since: now},
				"direct":  {known: true, since: now},
			},
		},
	}
	if install != nil {
		defer install(&d)()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.switchLocked(now.Add(2 * time.Second))
	require.Empty(t, audit.Find(journal.Query{}, nil).Entries, "all-down report before hysteresis")
	d.switchLocked(now.Add(3 * time.Second))
	assert.Len(t, audit.Find(journal.Query{}, nil).Entries, 1, "all-down reports at hysteresis threshold")
	d.switchLocked(now.Add(4 * time.Second))
	reports := audit.Find(journal.Query{}, nil).Entries
	require.Len(t, reports, 1, "all-down reports")
	got := reports[0]
	assert.Equal(t, "watchdog", got.Actor, "wrong all-down report: %+v", got)
	assert.Equal(t, "No working connection", got.Action, "wrong all-down report: %+v", got)
	assert.Equal(t, "primary", got.Target, "wrong all-down report: %+v", got)
	assert.Equal(t, "error", got.Result, "wrong all-down report: %+v", got)
	assert.Contains(t, got.Details, "\u00abPrimary exit\u00bb \u2192 \u00abBackup exit\u00bb", "wrong all-down report: %+v", got)
	assert.Contains(t, got.Details, "traffic remains on", "wrong all-down report: %+v", got)
	assert.True(t, strings.HasSuffix(got.Details, "\u00abPrimary exit\u00bb"), "wrong all-down report: %+v", got)
	assert.Empty(t, d.failover.activeLocked("primary"), "no-op switch changed selection")
	assert.Equal(t, "direct", d.failover.activeLocked("local"), "no-op switch changed selection")
	assert.False(t, d.failover.allDown["local"], "no-op switch reported Direct as unavailable")
}

func TestSubscriptionSelectionFailureKeepsActiveAndAudit(t *testing.T) {
	var logs bytes.Buffer
	audit := journal.New(journal.Options{Memory: 10})
	// With no running core, the zero engine refuses the switch to b.
	d := Daemon{
		cfg:      &model.Config{},
		log:      slog.New(slog.NewJSONHandler(&logs, nil)),
		journals: journal.Set{journal.Audit: audit},
		subscriptions: subscriptionRuntime{
			subChains: []compile.SubscriptionChain{{
				ID: "feed", Tag: compile.SubscriptionTagPrefix + "feed",
				Mode: model.SubscriptionManual, Selected: "b", Members: []string{"a", "b"},
			}},
		},
		failover: failoverRuntime{active: map[string]string{"feed": "a"}},
	}

	d.mu.Lock()
	d.switchSubscriptionsLocked(time.Unix(1_700_000_000, 0))
	active := d.failover.activeLocked("feed")
	d.mu.Unlock()

	assert.Equal(t, "a", active, "active member after rejected switch")
	for _, entry := range audit.Find(journal.Query{}, nil).Entries {
		assert.NotEqual(t, "ok", entry.Result, "rejected switch recorded a successful audit: %+v", entry)
	}
	for line := range bytes.Lines(logs.Bytes()) {
		var event map[string]any
		require.NoError(t, json.Unmarshal(line, &event), "decode selector diagnostic")
		msg, _ := event[slog.MessageKey].(string)
		if event[slog.LevelKey] == slog.LevelError.String() &&
			event["subscription"] == "feed" && event["to"] == "b" && strings.Contains(msg, "selector") {
			return
		}
	}
	assert.Failf(t, "no selector refusal diagnostic for subscription feed and member b", "%s", logs.Bytes())
}
