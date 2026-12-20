package daemon

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/sagernet/sing-box/adapter"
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
		if group != "subscription-feed" || tag != "backup" {
			t.Fatalf("unexpected selection %q/%q", group, tag)
		}
		return false
	})
	if err == nil || !strings.Contains(err.Error(), "feed") || !strings.Contains(err.Error(), "backup") {
		t.Fatalf("missing selection failure: %v", err)
	}
	if got := d.failover.activeLocked("feed"); got != "backup" {
		t.Fatalf("published unconfirmed selection %q", got)
	}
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
		if got := pick(chain, s.cur, hs, at(s.sec), down, up); got != s.want {
			t.Errorf("%s: %s, want %s", s.name, got, s.want)
		}
	}
	// fi has responded since 300 s; return after two minutes.
	set("fi", true, at(420))
	if got := pick(chain, "nl", hs, at(420), down, up); got != "fi" {
		t.Errorf("return to primary: %s", got)
	}

	// Nested fallback: fi and nl are down, so use de.
	hs = map[string]*health{}
	set("fi", false, at(0))
	set("nl", false, at(0))
	set("de", true, at(0))
	if got := pick(chain, "fi", hs, at(60), down, up); got != "de" {
		t.Errorf("fi and nl unavailable: %s, want de", got)
	}
	// While on de, nl failed later than fi, but fi recovered; return to fi.
	set("fi", true, at(60))
	if got := pick(chain, "de", hs, at(180), down, up); got != "fi" {
		t.Errorf("return past lower priority: %s", got)
	}
	// When active is down, a recently recovered higher-priority member is usable immediately.
	hs = map[string]*health{}
	set("fi", true, at(0))
	set("nl", false, at(0))
	set("de", false, at(0))
	if got := pick(chain, "nl", hs, at(60), down, up); got != "fi" {
		t.Errorf("active is down, fi healthy: %s", got)
	}
	// Keep the current selection when no member responds.
	set("fi", false, at(0))
	if got := pick(chain, "nl", hs, at(120), down, up); got != "nl" {
		t.Errorf("all down: %s", got)
	}
	// A terminal direct fallback is always considered available.
	if got := pick([]string{"fi", "nl", "direct"}, "nl", hs, at(120), down, up); got != "direct" {
		t.Errorf("last fallback direct: %s", got)
	}
	// An untested primary is considered available.
	if got := pick(chain, "fi", map[string]*health{}, at(0), down, up); got != "fi" {
		t.Errorf("before first probe: %s", got)
	}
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
	if !reflect.DeepEqual(got, []string{"wg", "tt", "backup"}) {
		t.Fatalf("not all enabled profiles are probed or disabled exclusions leaked: %v", got)
	}
}

func TestFailoverKeepsDirectSourceAcrossSelectionAndRestart(t *testing.T) {
	cfg, err := model.Parse([]byte(`
connections:
  - {id: vpn, type: link, link: "socks5://203.0.113.1:1080", fallback: direct}
networks:
  - {name: First, cidr: 198.51.100.0/25, mode: full, target: vpn, direct_source_ipv4: 192.0.2.78}
  - {name: Second, cidr: 198.51.100.128/25, mode: full, target: vpn, direct_source_ipv4: 192.0.2.79}
`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := compile.Compile(compile.Input{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Failover) != 1 || len(out.Failover[0].BoundDirect) != 2 {
		t.Fatalf("want one failover chain with two bound policy selectors: %+v", out.Failover)
	}
	fc := out.Failover[0]
	// Exercise the real compiled selectors without opening transparent listeners.
	var core map[string]json.RawMessage
	if err := json.Unmarshal(out.SingBox, &core); err != nil {
		t.Fatal(err)
	}
	delete(core, "inbounds")
	delete(core, "route")
	raw, err := json.Marshal(core)
	if err != nil {
		t.Fatal(err)
	}
	d := New(Options{})
	t.Cleanup(func() { _ = d.eng.Close() })
	d.cfg = cfg
	d.failover.setChainsLocked(out.Failover)
	start := func() {
		t.Helper()
		if _, err := d.eng.Apply(raw); err != nil {
			t.Fatal(err)
		}
	}
	assertSelected := func(t *testing.T, member string) {
		t.Helper()
		read := func(group, want string) {
			t.Helper()
			o, _, ok := d.eng.Outbound(group)
			if !ok {
				t.Fatalf("no selector %q", group)
			}
			if got := o.(adapter.OutboundGroup).Selected("tcp").Tag(); got != want {
				t.Errorf("selector %q chose %q, want %q", group, got, want)
			}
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
	if d.failover.activeLocked(fc.ID) != model.TargetDirect {
		t.Errorf("failover status should expose logical Direct, got %q", d.failover.activeLocked(fc.ID))
	}
	if err := d.eng.Close(); err != nil {
		t.Fatal(err)
	}
	if restarted, err := d.applyCoreLocked(context.Background(), raw); err != nil || !restarted {
		t.Fatalf("core did not restart: restarted=%v, error=%v", restarted, err)
	}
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
			if err := json.Unmarshal(raw, &graph); err != nil {
				t.Fatal(err)
			}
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
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.eng.Apply(broken); err != nil {
				t.Fatal(err)
			}
			d.failover.setActiveLocked(fc.ID, model.TargetDirect)
			assertSelected(t, model.TargetDirect)
			d.switchLocked(now.Add(time.Hour))
			assertSelected(t, model.TargetDirect)
			if got := d.failover.activeLocked(fc.ID); got != model.TargetDirect {
				t.Fatalf("failed transition advanced active member to %q", got)
			}
			if got := d.Status(t.Context()).Failover[fc.ID].Error; got != "" {
				t.Errorf("successful rollback reported degraded status: %s", got)
			}
		})
	}

	t.Run("restore failure does not admit a fresh core", func(t *testing.T) {
		var graph struct {
			Log       json.RawMessage  `json:"log"`
			Outbounds []map[string]any `json:"outbounds"`
		}
		if err := json.Unmarshal(raw, &graph); err != nil {
			t.Fatal(err)
		}
		for _, o := range graph.Outbounds {
			if o["tag"] == fc.BoundDirect[1].Tag {
				o["outbounds"] = []string{"vpn"}
			}
		}
		broken, err := json.Marshal(graph)
		if err != nil {
			t.Fatal(err)
		}
		d.failover.setActiveLocked(fc.ID, model.TargetDirect)
		restarted, err := d.applyCoreLocked(context.Background(), broken)
		if err == nil || !strings.Contains(err.Error(), "selector") || restarted || d.eng.Generation() != (engine.Generation{}) {
			t.Errorf("failed restore admitted a generation: restarted=%v, error=%v", restarted, err)
		}
		if got := d.failover.activeLocked(fc.ID); got != model.TargetDirect {
			t.Errorf("failed restore overwrote previous active member: %q", got)
		}
		if restarted, err := d.applyCoreLocked(context.Background(), raw); err != nil || !restarted {
			t.Fatalf("healthy graph was not restored: restarted=%v, error=%v", restarted, err)
		}
		assertSelected(t, model.TargetDirect)
	})
	t.Run("unchanged core keeps already active bound selections", func(t *testing.T) {
		d.failover.setActiveLocked(fc.ID, model.TargetDirect)
		d.reselectWith(func(group, tag string) bool {
			t.Errorf("unchanged failover unexpectedly selected %q on %q", tag, group)
			return false
		})
		if got := d.failover.activeLocked(fc.ID); got != model.TargetDirect {
			t.Errorf("unchanged Apply lost active Direct: %q", got)
		}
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
	if err == nil || !strings.Contains(err.Error(), `cannot restore selector "first"`) {
		t.Fatalf("rollback failure was not reported: %v", err)
	}
	if state["second"] != "second-direct" || state["shared"] != model.TargetDirect {
		t.Fatalf("rollback failure should not prevent restoring other selectors: %v", state)
	}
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
		if _, err := d.eng.Apply([]byte(graph)); err != nil {
			t.Fatal(err)
		}
		return d
	}
	check := func(t *testing.T, d *Daemon, active string, degraded bool, want ...string) {
		t.Helper()
		for i, group := range []string{"first", "second", "shared"} {
			o, _, ok := d.eng.Outbound(group)
			if !ok {
				t.Fatalf("no selector %q", group)
			}
			if got := o.(adapter.OutboundGroup).Selected("tcp").Tag(); got != want[i] {
				t.Errorf("selector %q = %q, want %q", group, got, want[i])
			}
		}
		status, err := json.Marshal(d.Status(t.Context()).Failover["vpn"])
		if err != nil {
			t.Fatal(err)
		}
		var info map[string]any
		if err := json.Unmarshal(status, &info); err != nil {
			t.Fatal(err)
		}
		message, _ := info["error"].(string)
		if info["active"] != active || (message != "") != degraded {
			t.Errorf("status = %s, want active %q, degraded %t", status, active, degraded)
		}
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
			if !d.eng.Select(group, "vpn") {
				t.Fatalf("could not initialize selector %q", group)
			}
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
		if !d.eng.Select("second", "backup") {
			t.Fatal("could not simulate another divergent selector")
		}
		// During another inconclusive DNS cycle, retry the held VPN choice
		// without waiting for a candidate or choosing Direct.
		d.switchDNSRecoveryLocked(nil, now.Add(2*time.Second))
		check(t, d, "vpn", true, "backup", "vpn", "vpn")
		if restarted, err := d.applyCoreLocked(t.Context(), []byte(raw)); err != nil || !restarted {
			t.Fatalf("healthy replacement: restarted=%v, error=%v", restarted, err)
		}
		check(t, d, "vpn", false, "vpn", "vpn", "vpn")
	})
}

func TestHealthVisibleWithoutFailoverChain(t *testing.T) {
	d := New(Options{})
	d.cfg = &model.Config{Connections: []model.Connection{{ID: "tt"}}}
	d.failover.health["tt"] = &health{}
	d.failover.health["tt"].record(false, 0, "timeout", time.Now())
	_, hs := d.failoverInfoLocked()
	if h, ok := hs["tt"]; !ok || h.OK || h.Error != "timeout" {
		t.Fatalf("missing standalone profile health: %v", hs)
	}
}
