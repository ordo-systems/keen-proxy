package daemon

import (
	"bytes"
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
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/configstore"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
	submembers "github.com/ordo-systems/keen-proxy/internal/subscription/members"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type tagOutbound struct {
	adapter.Outbound
	tag string
}

func (o tagOutbound) Tag() string { return o.tag }

func TestPickSubscriptionManual(t *testing.T) {
	sc := compile.SubscriptionChain{ID: "feed", Mode: model.SubscriptionManual, Selected: "feed-b", Members: []string{"feed-a", "feed-b"}}
	if got := pickSubscription(sc, "feed-a", map[string]*health{}, time.Now(), time.Minute, time.Minute); got != "feed-b" {
		t.Errorf("manual must honor selected: %s", got)
	}
	sc.Selected = "gone"
	if got := pickSubscription(sc, "feed-a", map[string]*health{}, time.Now(), time.Minute, time.Minute); got != model.TargetBlock {
		t.Errorf("missing manual selection must block: %s", got)
	}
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
	if got := pickSubscription(sc, "a", hs, now, down, down); got != "a" {
		t.Errorf("small improvement must keep current: %s", got)
	}
	// A clearly faster server wins.
	set("b", true, 30*time.Millisecond)
	if got := pickSubscription(sc, "a", hs, now, down, down); got != "b" {
		t.Errorf("2x improvement must switch: %s", got)
	}
	// Current down beyond hysteresis moves to the best responsive member.
	set("b", false, 0)
	hs["b"].since = now.Add(-2 * time.Minute)
	if got := pickSubscription(sc, "b", hs, now, down, down); got != "c" {
		t.Errorf("down member must fail over: %s", got)
	}
	// All down keeps the current member.
	set("a", false, 0)
	set("c", false, 0)
	hs["a"].since = now.Add(-2 * time.Minute)
	hs["c"].since = now.Add(-2 * time.Minute)
	if got := pickSubscription(sc, "b", hs, now, down, down); got != "b" {
		t.Errorf("all down must keep current: %s", got)
	}
	// Untested members keep the current selection.
	if got := pickSubscription(sc, "a", map[string]*health{}, now, down, down); got != "a" {
		t.Errorf("before probes: %s", got)
	}
	// Block-only chains stay blocked.
	blocked := compile.SubscriptionChain{ID: "feed", Members: []string{model.TargetBlock}}
	if got := pickSubscription(blocked, "", hs, now, down, down); got != model.TargetBlock {
		t.Errorf("blocked: %s", got)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	return servers
}

const linkA = "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A"
const linkB = "trojan://pw@b.example:443#B"

func TestStageRefreshedConfigMaterializes(t *testing.T) {
	cfg := stageConfig()
	next, changed := submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	if !changed {
		t.Fatal("first materialization must report a change")
	}
	if len(next.Connections) != 3 {
		t.Fatalf("connections: %d", len(next.Connections))
	}
	members := next.SubscriptionMembers("feed")
	if len(members) != 2 {
		t.Fatalf("members: %v", members)
	}
	for _, cn := range next.Connections {
		if cn.Subscription == "feed" && cn.Name == "" {
			t.Error("member without a display name")
		}
	}
	if err := next.Validate(); err != nil {
		t.Fatalf("refreshed config invalid: %v", err)
	}
	// Same feed again: no change.
	_, changedAgain := submembers.Refresh(next, "feed", parseServers(t, linkA, linkB))
	if changedAgain {
		t.Error("identical feed reported as changed")
	}
}

func TestStageRefreshedConfigStableOrder(t *testing.T) {
	cfg := stageConfig()
	next, _ := submembers.Refresh(cfg, "feed", parseServers(t, linkA, linkB))
	reordered, changed := submembers.Refresh(next, "feed", parseServers(t, linkB, linkA))
	if changed {
		t.Error("provider reshuffle must not change the config")
	}
	for i, cn := range next.Connections {
		if reordered.Connections[i].ID != cn.ID {
			t.Error("member order is not stable")
		}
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
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("connection order = %v, want %v", got, tt.want)
			}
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
	if !found {
		t.Error("disabled flag lost across refresh")
	}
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
	if !changed {
		t.Fatal("credential rotation must change the config")
	}
	s := refreshed.Subscriptions[0]
	if s.Mode != model.SubscriptionManual || s.Selected == "" || s.Selected == selected {
		t.Fatalf("selection not remapped: %+v", s)
	}
	for _, cn := range refreshed.Connections {
		if cn.ID == s.Selected && cn.Link != rotated {
			t.Error("remapped selection points at the wrong server")
		}
	}
	// Losing the pin must not authorize automatic routing, even after restart.
	dropped, _ := submembers.Refresh(refreshed, "feed", parseServers(t, linkB))
	raw, err := dropped.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := model.Parse(raw)
	if err != nil {
		t.Fatalf("lost pin must survive a restart: %v", err)
	}
	// Even if the formerly selected server returns, only the operator can
	// release a lost selection.
	returned, _ := submembers.Refresh(reloaded, "feed", parseServers(t, rotated, linkB))
	for _, cfg := range []*model.Config{dropped, reloaded, returned} {
		s := cfg.Subscriptions[0]
		if s.Mode != model.SubscriptionManual || s.Selected != "" || !s.SelectionRequired {
			t.Fatalf("lost pin must require explicit selection: %+v", s)
		}
	}
}

func TestStageRefreshedConfigManualInitialSelection(t *testing.T) {
	cfg := stageConfig()
	cfg.Subscriptions[0].Mode = model.SubscriptionManual
	servers := parseServers(t, linkA, linkB)
	reversed := parseServers(t, linkB, linkA)
	next, changed := submembers.Refresh(cfg, "feed", servers)
	if !changed {
		t.Fatal("first materialization must report a change")
	}
	if err := next.Validate(); err != nil {
		t.Fatalf("materialized manual config invalid: %v", err)
	}
	assertSelected := func(cfg *model.Config, want string) {
		t.Helper()
		if selected := cfg.SubscriptionByID("feed").Selected; selected != membersByLink(t, cfg)[want].ID || selected == "" {
			t.Fatalf("manual selection is %q, want first provider endpoint %q", selected, want)
		}
	}
	assertSelected(next, linkA)
	again, changed := submembers.Refresh(next, "feed", reversed)
	if changed {
		t.Fatal("reordering the feed changed the existing manual selection or order")
	}
	assertSelected(again, linkA)

	// Reuse fixed IDs for both orderings so one assertion always catches an
	// implementation that selects by opaque ID rather than provider order.
	next.SubscriptionByID("feed").Selected = ""
	for _, order := range [][]subscription.Server{servers, reversed} {
		materialized, _ := submembers.Refresh(next, "feed", order)
		assertSelected(materialized, order[0].Link)
	}
}

func TestStageRefreshedConfigNameOnly(t *testing.T) {
	cfg := stageConfig()
	next, _ := submembers.Refresh(cfg, "feed", parseServers(t, linkA))
	renamed := "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#NewName"
	refreshed, changed := submembers.Refresh(next, "feed", parseServers(t, renamed))
	if !changed {
		t.Fatal("rename must persist")
	}
	if refreshed.Connections[len(refreshed.Connections)-1].Name != "NewName" {
		t.Error("name not updated")
	}
}

func TestFetchBackoff(t *testing.T) {
	prev := time.Duration(0)
	for i := 1; i <= 10; i++ {
		d := fetchBackoff(i)
		if d < prev {
			t.Fatalf("backoff decreased at %d", i)
		}
		if d > 10*time.Minute {
			t.Fatalf("backoff exceeds cap: %v", d)
		}
		prev = d
	}
	if fetchBackoff(1) != 30*time.Second {
		t.Errorf("first backoff: %v", fetchBackoff(1))
	}
}

// selectorNow reports the member the live engine currently routes through.
func selectorNow(t *testing.T, d *Daemon, tag string) string {
	t.Helper()
	o, _, ok := d.eng.Outbound(tag)
	if !ok {
		t.Fatalf("selector %q not running", tag)
	}
	g, ok := o.(adapter.OutboundGroup)
	if !ok {
		t.Fatalf("%q is not an outbound group", tag)
	}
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
		if sub.Selected != primary || sub.SelectionRequired || !reflect.DeepEqual(sub.ManualBackups, want) {
			t.Fatalf("primary = %q, selection required = %t, backups = %v; want primary %q and backups %v",
				sub.Selected, sub.SelectionRequired, sub.ManualBackups, primary, want)
		}
		if err := next.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	shuffled, changed := submembers.Refresh(cfg, "feed", parseServers(t, linkC, linkB, linkA))
	if changed {
		t.Error("provider reshuffle changed config")
	}
	check(shuffled, first, second)
	// A JSON client can explicitly send an empty array instead of omitting it.
	shuffled.Subscriptions[0].ManualBackups = []string{}
	if _, changed := submembers.Refresh(shuffled, "feed", parseServers(t, linkA, linkB, linkC)); changed {
		t.Fatal("empty backup list triggered a redundant refresh Apply")
	}

	next, changed := submembers.Refresh(cfg, "feed", parseServers(t, linkC, linkA, rotated))
	replacement := membersByLink(t, next)[rotated].ID
	if !changed || replacement == "" || replacement == first {
		t.Fatalf("rotated profile did not get a new ID: %q, previous %q", replacement, first)
	}
	check(next, replacement, second)

	ambiguous, _ := submembers.Refresh(next, "feed", parseServers(t, linkC, linkA,
		"trojan://two@b.example:443#B2", "trojan://three@b.example:443#B3"))
	check(ambiguous, second)

	for _, remaining := range []string{linkA, rotated} {
		dropped, _ := submembers.Refresh(next, "feed", parseServers(t, remaining))
		sub := dropped.Subscriptions[0]
		if len(sub.ManualBackups) != 0 || sub.SelectionRequired != (remaining != linkA) {
			t.Fatalf("unexpected selection after member removal: %+v", sub)
		}
	}
	next.DNS.Connection = "feed"
	draft := next.Clone()
	if !dnsRouteMatches(next, draft) {
		t.Fatal("identical DNS route rejected")
	}
	draft.Subscriptions[0].ManualBackups = []string{second, replacement}
	if dnsRouteMatches(next, draft) {
		t.Fatal("DNS route comparison ignored changed manual order")
	}
}

// Exercise the live selector without opening inbound listeners.
func applySubscriptionOutbounds(t *testing.T, d *Daemon) bool {
	t.Helper()
	out, err := compile.Compile(compile.Input{Config: d.cfg, RuleSetDir: d.opt.RuleSetDir})
	if err != nil {
		t.Fatal(err)
	}
	var compiled struct {
		Outbounds json.RawMessage `json:"outbounds"`
	}
	if err := json.Unmarshal(out.SingBox, &compiled); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(compiled)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := d.eng.Apply(raw)
	if err != nil {
		t.Fatal(err)
	}
	d.subChains = out.Subscriptions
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
			if err := d.Apply(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			for i, id := range m {
				d.health[id] = &health{}
				d.health[id].record(i != 0, time.Millisecond, "", now.Add(-time.Hour))
			}
			d.switchSubscriptionsLocked(now)
			check := func(want string) {
				t.Helper()
				got := selectorNow(t, d, compile.SubscriptionTagPrefix+"feed")
				if got != want || d.Status(t.Context()).Subscriptions["feed"].Active != want {
					t.Fatalf("selector %q, status %q, want %q", got, d.active["feed"], want)
				}
			}
			draft := d.Config()
			if rollback {
				check(m[1])
				d.health[m[0]].record(true, time.Millisecond, "", now)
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
				if err := d.Apply(t.Context(), draft); !errors.Is(err, fail) {
					t.Fatalf("want firewall failure, got %v", err)
				}
				restoredCore := d.eng.Generation()
				if changed := restoredCore != core; changed != disablePrimary {
					t.Fatalf("core generation changed across rollback: %t, want %t", changed, disablePrimary)
				}
				check(m[1])
				if got := d.Status(t.Context()).Health[m[0]]; !got.OK || got.Unknown || !got.Checked.Equal(now) {
					t.Fatalf("rollback did not restore the former primary's successful probe at %v: %+v", now, got)
				}
				if err := d.Apply(t.Context(), draft); err != nil {
					t.Fatal(err)
				}
				if changed := d.eng.Generation() != restoredCore; changed != disablePrimary {
					t.Fatalf("core generation changed on retry: %t, want %t", changed, disablePrimary)
				}
				check(m[2])
				if disablePrimary {
					if _, ok := d.health[m[0]]; ok {
						t.Fatal("successful retry retained cached health for the disabled former primary")
					}
				}
				return
			}
			check(m[0])
			draft.Failover.URL = "https://new.example/probe"
			draft.Subscriptions[0].ManualBackups = []string{m[1]}
			if err := d.Apply(t.Context(), draft); err != nil {
				t.Fatal(err)
			}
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
		if err := d.Apply(t.Context(), cfg); err != nil {
			t.Fatal(err)
		}
		_, core, ok := d.eng.Outbound(tag)
		if !ok {
			t.Fatal("selector is not running")
		}
		draft := d.Config()
		draft.Subscriptions[0].ManualBackups = []string{m[3], m[2]}
		if err := d.Apply(t.Context(), draft); err != nil {
			t.Fatal(err)
		}
		if core.Err() != nil {
			t.Fatal("adding backups restarted the engine")
		}
	}) {
		return
	}

	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	if blocked, err := d.startLocked(t.Context(), d.applyLocked); err != nil || blocked != nil {
		t.Fatalf("reload saved configuration: blocked=%t, err=%v", blocked != nil, err)
	}
	if got, want := d.Config().Subscriptions[0].ManualBackups, []string{m[3], m[2]}; !reflect.DeepEqual(got, want) {
		t.Fatalf("reloaded backups = %v, want %v", got, want)
	}
	now := time.Now()
	down := time.Duration(cfg.Failover.DownAfter) * time.Second
	up := time.Duration(cfg.Failover.UpAfter) * time.Second
	for i, id := range m {
		d.health[id] = &health{}
		d.health[id].record(i != 0, time.Duration(i)*time.Millisecond, "", now)
	}
	check := func(at time.Time, want string) {
		t.Helper()
		d.switchSubscriptionsLocked(at)
		active := d.Status(t.Context()).Subscriptions["feed"].Active
		if got := selectorNow(t, d, tag); got != want || active != want {
			t.Fatalf("selector %q, status %q, want %q", got, active, want)
		}
	}
	check(now, m[0])
	check(now.Add(down), m[3])
	d.health[m[3]].record(false, 0, "", now.Add(down))
	check(now.Add(2*down), m[2])
	d.health[m[0]].record(true, time.Millisecond, "", now.Add(2*down))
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
		if err := d.Apply(t.Context(), draft); err != nil {
			t.Fatal(err)
		}
	}
	disable(m[3])
	// Even a successful probe result must not make a disabled backup eligible.
	d.health[m[3]] = &health{}
	d.health[m[3]].record(true, time.Millisecond, "", now.Add(2*down+up))
	d.health[m[0]].record(false, 0, "", now.Add(2*down+up))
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
	if len(members) != 2 {
		t.Fatalf("members: %v", members)
	}
	first, second := members[0], members[1]
	cfg.Subscriptions[0].Selected = second
	d.cfg = cfg

	applySubscriptionOutbounds(t, d)
	defer d.eng.Close()
	if got := selectorNow(t, d, compile.SubscriptionTagPrefix+"feed"); got != second {
		t.Fatalf("initial manual selection: engine routes via %q, want %q", got, second)
	}

	// Selecting the first member again changes no engine bytes; the live
	// selector must still move back from second to first.
	cfg.Subscriptions[0].Selected = first
	if restarted := applySubscriptionOutbounds(t, d); restarted {
		t.Fatal("manual selection must not restart the engine")
	}
	if got := selectorNow(t, d, compile.SubscriptionTagPrefix+"feed"); got != first {
		t.Errorf("B -> A without restart: engine still routes via %q, want %q", got, first)
	}
	if d.active["feed"] != first {
		t.Errorf("status active = %q, want %q", d.active["feed"], first)
	}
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
	if err := cfg.Validate(); err != nil {
		t.Fatalf("empty feed must be valid for strict DNS: %v", err)
	}
	d.cfg = cfg
	before, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// The feed then materializes an engine-valid outbound that strict DNS
	// forbids; applying it must fail before any runtime or disk change.
	next, changed := submembers.Refresh(cfg, "feed", []subscription.Server{{
		Name: "st", Outbound: map[string]any{"type": "shadowtls", "server": "st.example", "server_port": 443, "version": 3, "password": "pw"},
	}})
	if !changed {
		t.Fatal("materialization must report a change")
	}
	if err := d.applySubscriptionConfigLocked(context.Background(), next, "feed", "periodic", true); !errors.Is(err, errInvalidRevision) {
		t.Fatalf("validation must reject the shadowtls member for strict DNS, got %v", err)
	}
	if d.cfg != cfg {
		t.Error("rejected refresh replaced the live config")
	}
	after, err := d.cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("rejected refresh changed the config")
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Error("rejected refresh persisted a config")
	}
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
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatalf("apply 1.0 profile shape: %v", err)
	}

	assertIntent := func(cfg *model.Config) (selected, disabled string) {
		t.Helper()
		for _, cn := range cfg.Connections {
			if cn.Subscription != "feed" {
				continue
			}
			if cn.Outbound["network"] == nil {
				t.Fatal("refresh did not apply the provider's network option")
			}
			switch fmt.Sprint(cn.Outbound["server_port"]) {
			case "1080":
				requireOpaqueFeedMemberID(t, cn.ID, legacyFeedIDOne)
				if cn.Disabled {
					t.Fatal("selected SOCKS endpoint became disabled")
				}
				selected = cn.ID
			case "1081":
				requireOpaqueFeedMemberID(t, cn.ID, legacyFeedIDTwo)
				if !cn.Disabled {
					t.Fatal("disabled SOCKS endpoint became enabled")
				}
				disabled = cn.ID
			default:
				t.Fatalf("unexpected SOCKS endpoint: %+v", cn.Outbound)
			}
		}
		if sub := cfg.SubscriptionByID("feed"); selected == "" || disabled == "" || sub.Selected != selected || sub.SelectionRequired {
			t.Fatalf("refresh lost legacy intent: %+v", sub)
		}
		return selected, disabled
	}
	if err := d.RefreshSubscription(t.Context(), "feed"); err != nil {
		t.Fatalf("refresh unchanged provider JSON: %v", err)
	}
	first := d.Config()
	selected, disabled := assertIntent(first)
	if got := selectorNow(t, d, compile.SubscriptionTagPrefix+"feed"); got != selected {
		t.Fatalf("live selector = %q, want %q", got, selected)
	}
	if err := d.RefreshSubscription(t.Context(), "feed"); err != nil {
		t.Fatalf("repeat refresh: %v", err)
	}
	again := d.Config()
	if a, b := assertIntent(again); a != selected || b != disabled || again.Revision != first.Revision {
		t.Fatal("repeat refresh changed the migrated config")
	}
	reloaded, err := configstore.Load(path)
	if err != nil {
		t.Fatalf("reload migrated configuration: %v", err)
	}
	if a, b := assertIntent(reloaded); a != selected || b != disabled {
		t.Fatal("reload changed the migrated member IDs")
	}
}

func TestStageRefreshedConfigLegacyJSONHysteriaOptions(t *testing.T) {
	const profile = `{"type":"hysteria2","server":"edge.example","server_port":443,"server_ports":["443:444"],"hop_interval":"5s","password":"one"`
	for key, value := range map[string]string{"hop_interval_max": "10s", "bbr_profile": "standard"} {
		t.Run(key, func(t *testing.T) {
			old, err := subscription.Parse([]byte(`[` + profile + `}]`))
			if err != nil {
				t.Fatal(err)
			}
			cfg := legacyFeedConfig(t, legacyFeedIDOne, model.Connection{
				ID: legacyFeedIDOne, Name: "Edge", Subscription: "feed", Type: model.ConnSingBox, Outbound: old[0].Outbound,
			})
			servers, err := subscription.Parse(fmt.Appendf(nil, `[%s,%q:%q}]`, profile, key, value))
			if err != nil {
				t.Fatal(err)
			}
			next, _ := submembers.Refresh(cfg, "feed", servers)
			sub := next.SubscriptionByID("feed")
			if sub.SelectionRequired || sub.Selected != next.Connections[0].ID {
				t.Fatalf("newly retained option lost the legacy selection: %+v", sub)
			}
			if got := next.Connections[0].Outbound[key]; got != value {
				t.Fatalf("newly retained option %q = %v, want %q", key, got, value)
			}
		})
	}
}

func TestStageRefreshedConfigLegacyJSONRejectsAmbiguousIntent(t *testing.T) {
	const profile = `{"type":"socks","server":"edge.example","server_port":1080,"password":"one"`
	const tcp = profile + `,"network":"tcp"}`
	const udp = profile + `,"network":"udp"}`
	for _, tc := range []struct {
		name        string
		oldID       string
		oldSiblings string
		newProfiles string
	}{
		{"two newly distinct variants", legacyFeedIDOne, "", tcp + `,` + udp},
		{"variant alongside old shape", legacyFeedIDOne, "", tcp + `,` + profile + `}`},
		{"already materialized sibling", legacyFeedIDOne, `,` + tcp, udp},
		{"ordinary opaque profile update", feedMemberPrefix + "base", "", tcp},
		{"ambiguous upgrade and credential rotation", legacyFeedIDOne, "", tcp + `,` + udp + `,` + strings.Replace(profile, `"one"`, `"two"`, 1) + `}`},
		{"unverified credential change", legacyFeedIDOne, "", strings.Replace(tcp, `"one"`, `"two"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, err := subscription.Parse([]byte(`[` + profile + `}` + tc.oldSiblings + `]`))
			if err != nil {
				t.Fatal(err)
			}
			members := []model.Connection{{
				ID: tc.oldID, Name: "Selected", Subscription: "feed", Type: model.ConnSingBox, Outbound: old[0].Outbound, Disabled: true,
			}}
			if len(old) == 2 {
				members = append(members, model.Connection{
					ID: feedMemberPrefix + "tcp", Name: "TCP", Subscription: "feed", Type: model.ConnSingBox, Outbound: old[1].Outbound,
				})
			}
			cfg := legacyFeedConfig(t, tc.oldID, members...)
			servers, err := subscription.Parse([]byte(`[` + tc.newProfiles + `]`))
			if err != nil {
				t.Fatal(err)
			}
			next, _ := submembers.Refresh(cfg, "feed", servers)
			if sub := next.SubscriptionByID("feed"); sub.Selected != "" || !sub.SelectionRequired {
				t.Fatalf("refresh transferred an ambiguous manual selection: %+v", sub)
			}
			for _, cn := range next.Connections {
				if cn.Disabled {
					t.Fatalf("refresh transferred ambiguous disabled state to %q", cn.Name)
				}
			}
		})
	}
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
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := d.RefreshSubscription(t.Context(), "feed"); err != nil {
		t.Fatalf("initial YAML refresh: %v", err)
	}
	good := d.Config()
	if len(good.Connections) != 1 || good.Connections[0].Name != "Original" || good.Connections[0].Type != model.ConnSingBox {
		t.Fatalf("initial YAML refresh did not materialize the expected member: %+v", good.Connections)
	}
	id := good.Connections[0].ID
	tag := compile.SubscriptionTagPrefix + "feed"
	if got := selectorNow(t, d, tag); got != id {
		t.Fatalf("live selector = %q, want %q", got, id)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	for _, invalid := range []struct {
		name string
		body string
	}{
		{name: "invalid-list", body: "proxies: {name: not-a-list}\n"},
		{name: "truncated-after-valid-proxy", body: renamed + "  - {name: Backup, server:"},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			body.Store(&invalid.body)
			if err := d.RefreshSubscription(t.Context(), "feed"); err == nil {
				t.Fatal("invalid provider YAML was accepted")
			}
			if st := d.Status(t.Context()).Subscriptions["feed"]; st.Error == "" || st.Pending {
				t.Fatalf("invalid refresh did not report a failure without staging: %+v", st)
			}
			if current := d.Config(); !reflect.DeepEqual(current.Connections, good.Connections) || selectorNow(t, d, tag) != id {
				t.Fatal("invalid refresh replaced the working list or live selection")
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, saved) {
				t.Fatal("invalid refresh changed the saved configuration")
			}
		})
	}

	body.Store(&renamed)
	if err := d.RefreshSubscription(t.Context(), "feed"); err != nil {
		t.Fatalf("valid YAML refresh after failure: %v", err)
	}
	updated := d.Config()
	if len(updated.Connections) != 1 || updated.Connections[0].Name != "Renamed" || updated.Connections[0].ID != id {
		t.Fatalf("rename did not update the name and preserve ID %q: %+v", id, updated.Connections)
	}
	if st := d.Status(t.Context()).Subscriptions["feed"]; st.Error != "" || st.Pending || selectorNow(t, d, tag) != id {
		t.Fatalf("rename did not clear the error and keep the live selection: %+v", st)
	}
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
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	committed := d.cfg
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(raw) + 1; n > MaxConfigJSONBytes || n+len(oversized)-len(linkB) <= MaxConfigJSONBytes {
		t.Fatalf("fixture did not fit before refresh or will not exceed the JSON budget after it: %d bytes", n)
	}
	before, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	oldMember := cfg.SubscriptionMembers("feed")[0]
	err = d.RefreshSubscription(t.Context(), "feed")
	if !errors.Is(err, errInvalidRevision) || !strings.Contains(err.Error(), "use a smaller feed") {
		t.Fatalf("expected actionable oversized config rejection, got %v", err)
	}
	if strings.Contains(err.Error(), privateName) {
		t.Fatal("oversized refresh exposed feed details")
	}
	st := d.Status(t.Context()).Subscriptions["feed"]
	if st.Pending || st.Error != err.Error() || !time.Now().Before(d.subs["feed"].nextRetry) {
		t.Fatalf("oversized revision was not discarded with a visible error and backoff: %+v", st)
	}
	after, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if d.cfg != committed || d.live.Load() != committed || !reflect.DeepEqual(before, after) || selectorNow(t, d, compile.SubscriptionTagPrefix+"feed") != oldMember {
		t.Fatal("oversized refresh changed working configuration, routing, or disk")
	}

	recovered := linkA
	body.Store(&recovered)
	d.subs["feed"].nextRetry = time.Now().Add(-time.Second)
	d.subs["feed"].lastCheck = time.Now().Add(-time.Hour)
	d.subscriptionTick(t.Context())
	if st = d.Status(t.Context()).Subscriptions["feed"]; st.Error != "" || st.Pending ||
		len(d.cfg.Connections) != 1 || d.cfg.Connections[0].Link != linkA {
		t.Fatalf("valid follow-up did not clear the rejection and activate: %+v", st)
	}
}

func TestRefreshedConfigSizeIncludesCommittedRevisionAndNewline(t *testing.T) {
	d := New(Options{})
	d.revisionSeq = 35 // The commit advances to "10" in base 36.
	cfg := stageConfig()
	cfg.Revision = d.revisionEpoch + ":10"
	cfg.Groups = []model.Group{{Name: "<", Target: model.TargetDirect}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	left := MaxConfigJSONBytes - len(raw) - 1
	// Each '<' occupies six bytes on the wire with default JSON escaping.
	cfg.Groups[0].Name += strings.Repeat("<", left/6) + strings.Repeat("x", left%6)
	cfg.Revision = ""
	if err := d.checkRefreshedConfigSizeLocked(cfg); err != nil {
		t.Fatalf("configuration exactly at the PUT limit was rejected: %v", err)
	}
	cfg.Groups[0].Name += "x"
	if err := d.checkRefreshedConfigSizeLocked(cfg); !errors.Is(err, errInvalidRevision) {
		t.Fatalf("configuration one byte over the PUT limit was accepted: %v", err)
	}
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
	if err := d.ApplyPendingSubscription(ctx, "missing", cfg.Revision, "rev"); err == nil {
		t.Error("unknown subscription accepted")
	}
	if err := d.ApplyPendingSubscription(ctx, "feed", cfg.Revision, "rev"); !errors.Is(err, ErrStaleRevision) {
		t.Error("apply without a staged update accepted")
	}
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
	if err := d.ApplyPendingSubscription(ctx, "feed", cfg.Revision, "rev-other"); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("stale revision must be a conflict, got %v", err)
	}
	if st.pending == nil {
		t.Fatal("stale revision must not discard the staged list")
	}
	if err := d.ApplyPendingSubscription(ctx, "feed", cfg.Revision, "rev-invalid"); !errors.Is(err, errInvalidRevision) {
		t.Fatal("invalid staged candidate must fail")
	}
	if st.pending != nil {
		t.Fatal("deterministically invalid revision must be discarded, not retried forever")
	}
	if st.err == "" {
		t.Error("rejection must stay observable in status")
	}
	if !time.Now().Before(st.nextRetry) {
		t.Error("rejection must back off the next fetch")
	}
	if d.cfg != cfg {
		t.Error("failed apply replaced the live config")
	}
	// A transient failure keeps the staged list and backs off activation
	// without starving later downloads of the same feed.
	st.pending = &pendingSubscriptionUpdate{servers: parseServers(t, linkA, linkB), since: time.Now(), reason: "manual", revision: "rev-2"}
	d.closed = true
	if err := d.applyPendingLocked(ctx, "feed", true); err == nil {
		t.Fatal("stopping daemon must fail the apply")
	}
	d.closed = false
	if st.pending == nil {
		t.Fatal("transient failure dropped the staged list")
	}
	if !time.Now().Before(st.nextApplyRetry) {
		t.Error("transient failure must back off the next apply attempt")
	}
	if d.cfg != cfg {
		t.Error("failed apply replaced the live config")
	}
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
	if !d.subscriptionInUseLocked("feed") {
		t.Error("group target must mark the subscription in use")
	}
	now := time.Now()
	if d.subscriptionDownLocked("feed", now) {
		t.Error("unprobed members are not down")
	}
	d.health["feed-a"] = &health{}
	d.health["feed-b"] = &health{}
	d.health["feed-a"].record(false, 0, "timeout", now.Add(-2*time.Minute))
	d.health["feed-b"].record(false, 0, "timeout", now.Add(-2*time.Minute))
	if !d.subscriptionDownLocked("feed", now) {
		t.Error("sustained failure of all members must report down")
	}
	d.health["feed-b"].record(true, 10*time.Millisecond, "", now)
	if d.subscriptionDownLocked("feed", now) {
		t.Error("one responsive member means not down")
	}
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
	if st.pending != nil {
		t.Fatal("invalid revision must be discarded by the tick")
	}
	if st.err == "" || !time.Now().Before(st.nextRetry) {
		t.Fatalf("rejection must be observable and backed off: err=%q retry=%v", st.err, st.nextRetry)
	}
	if d.cfg != cfg {
		t.Fatal("rejected revision replaced the live config")
	}

	// The provider fixes the feed; once the backoff expires, the scheduler
	// must download and apply the valid revision on its own.
	valid := linkA + "\n" + linkB
	body.Store(&valid)
	st.nextRetry = time.Now().Add(-time.Second)
	d.subscriptionTick(ctx)
	if st.pending != nil {
		t.Fatalf("valid revision must apply after recovery: err=%q", st.err)
	}
	if st.err != "" {
		t.Errorf("recovery left an error: %q", st.err)
	}
	if len(d.cfg.SubscriptionMembers("feed")) != 2 {
		t.Errorf("recovered config members: %v", d.cfg.SubscriptionMembers("feed"))
	}
	if saved, err := configstore.Load(filepath.Join(dir, "config.yaml")); err != nil || len(saved.SubscriptionMembers("feed")) != 2 {
		t.Errorf("recovered config not persisted: %v (%v)", saved, err)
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
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	committed := d.live.Load()
	member := cfg.SubscriptionMembers("feed")[0]
	// Apply starts background work that takes d.mu, so hold it for the
	// *Locked calls exactly as production callers do.
	d.mu.Lock()
	for _, id := range cfg.SubscriptionMembers("feed") {
		d.health[id] = &health{}
		d.health[id].record(false, 0, "timeout", time.Now().Add(-2*time.Minute))
	}
	down := d.subscriptionDownLocked("feed", time.Now())
	d.mu.Unlock()
	if !down {
		t.Fatal("fixture did not mark all members down")
	}
	_, oldCore, ok := d.eng.Outbound(member)
	if !ok {
		t.Fatal("old member is not running")
	}
	file := filepath.Join(d.opt.RuleSetDir, compile.FullClientRuleSetFilename("obsolete"))
	if err := os.WriteFile(file, []byte("fixture"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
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
	d.readTopology = func(cfg *model.Config) (netfilter.Topology, error) {
		if flow == nil {
			meta := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.7"), 443)}
			flow = d.stats.RoutedConnection(ctx, inbound, meta, nil, tagOutbound{tag: member})
		}
		return readTopology(cfg)
	}
	if err := applyPending(); err != nil {
		t.Fatal(err)
	}
	if flow == nil {
		t.Fatal("the attempt never reached topology preparation")
	}
	defer flow.Close()
	after, err := configstore.Load(path)
	if err != nil || !reflect.DeepEqual(before, after) || st.pending != pending || d.live.Load() != committed || oldCore.Err() != nil {
		t.Fatal("late flow did not preserve the active configuration, core, and staged list")
	}
	if d.domainGeneration.Load() != generation || runner.attempts != attempts {
		t.Fatal("deferral republished dependencies or reinstalled interception")
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("deferral pruned an existing rule file: %v", err)
	}
	flow.Close()
	if err := applyPending(); err != nil || st.pending != nil || oldCore.Err() == nil {
		t.Fatalf("idle retry did not activate the staged replacement: %v", err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful apply did not prune obsolete rule file: %v", err)
	}
}
