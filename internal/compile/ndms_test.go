package compile

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// TestNDMSOverlayRespectsOnlyExplicitClientRouting guards the reset contract:
// a name or pinned IP alone is identity, not a routing override, while an
// explicit mode or target always wins over the overlay.
func TestNDMSOverlayRespectsOnlyExplicitClientRouting(t *testing.T) {
	const (
		namedMAC   = "02:00:00:00:00:01"
		pinnedMAC  = "02:00:00:00:00:02"
		manualMAC  = "02:00:00:00:00:03"
		targetMAC  = "02:00:00:00:00:04"
		unnamedMAC = "02:00:00:00:00:05"
	)
	cfg := &model.Config{
		LAN:      model.LAN{Interface: "br0"},
		Networks: []model.Network{{Name: "LAN", CIDR: "192.0.2.0/24", Mode: model.ModeFull, Target: model.TargetDirect}},
		Clients: []model.Client{
			{Name: "Named", MAC: namedMAC},
			{Name: "Pinned", MAC: pinnedMAC, IP: "192.0.2.12"},
			{Name: "Manual", MAC: manualMAC, Mode: model.ModeFull, Target: model.TargetDirect},
			{Name: "Targeted", MAC: targetMAC, Target: model.TargetDirect},
			{Name: "Unnamed", MAC: unnamedMAC},
		},
	}
	neighbors := devices.Neighbors{Unique: map[string]devices.ARPBinding{
		namedMAC:   {IP: netip.MustParseAddr("192.0.2.11")},
		manualMAC:  {IP: netip.MustParseAddr("192.0.2.13")},
		targetMAC:  {IP: netip.MustParseAddr("192.0.2.14")},
		unnamedMAC: {IP: netip.MustParseAddr("192.0.2.15")},
	}}
	members := map[string]bool{
		namedMAC:   true,  // identity: follows NDMS Split
		pinnedMAC:  false, // identity with a pinned IP: follows NDMS Off
		manualMAC:  false, // explicit Full wins over NDMS Off
		targetMAC:  true,  // explicit target wins over NDMS Split
		unnamedMAC: false, // identity: follows NDMS Off
	}
	plan := netfilter.Plan{}
	clients, _ := policies(Input{Config: cfg, Neighbors: neighbors, NDMSMembers: members}, &plan)
	want := map[netip.Addr]policy{
		netip.MustParseAddr("192.0.2.11"): {netip.MustParsePrefix("192.0.2.11/32"), model.ModeSplit, model.TargetDirect},
		netip.MustParseAddr("192.0.2.12"): {netip.MustParsePrefix("192.0.2.12/32"), model.ModeOff, model.TargetDirect},
		netip.MustParseAddr("192.0.2.13"): {netip.MustParsePrefix("192.0.2.13/32"), model.ModeFull, model.TargetDirect},
		netip.MustParseAddr("192.0.2.14"): {netip.MustParsePrefix("192.0.2.14/32"), model.ModeFull, model.TargetDirect},
		netip.MustParseAddr("192.0.2.15"): {netip.MustParsePrefix("192.0.2.15/32"), model.ModeOff, model.TargetDirect},
	}
	if len(clients) != len(want) {
		t.Fatalf("client policies = %+v, want one per address", clients)
	}
	for _, got := range clients {
		want, ok := want[got.source.Addr()]
		if !ok || got != want {
			t.Fatalf("client policy %+v, want %+v", got, want)
		}
	}
	if len(plan.Excluded) != 2 || plan.Excluded[0] != netip.MustParseAddr("192.0.2.12") || plan.Excluded[1] != netip.MustParseAddr("192.0.2.15") {
		t.Fatalf("excluded = %v, want the pinned and unnamed NDMS-Off addresses", plan.Excluded)
	}
	for _, addr := range []string{"192.0.2.11", "192.0.2.13", "192.0.2.14"} {
		if prefix := netip.PrefixFrom(netip.MustParseAddr(addr), 32); !slices.Contains(plan.Sources, prefix) {
			t.Fatalf("source %s missing from %v", addr, plan.Sources)
		}
	}

	// Without an overlay the same identity rows keep their legacy inheritance.
	legacyPlan := netfilter.Plan{}
	legacy, _ := policies(Input{Config: cfg, Neighbors: neighbors}, &legacyPlan)
	if len(legacy) != len(cfg.Clients) || len(legacyPlan.Excluded) != 0 {
		t.Fatalf("legacy policies = %+v (excluded %v)", legacy, legacyPlan.Excluded)
	}
	for _, pol := range legacy {
		if pol.mode != model.ModeFull {
			t.Fatalf("legacy identity policy %+v should inherit Full", pol)
		}
	}
}

// TestNDMSOffExcludedFromOverlappingSources guards the kernel contract: an Off
// address inside an Off network must still be excluded when any other active
// network intercepts the same address. Reading only the first matching network
// left the firewall intercepting a device the panel shows as Off.
func TestNDMSOffExcludedFromOverlappingSources(t *testing.T) {
	const (
		pinnedMAC  = "02:00:00:00:00:01"
		learnedMAC = "02:00:00:00:00:02"
	)
	cfg := &model.Config{
		LAN: model.LAN{Interface: "br0"},
		Networks: []model.Network{
			{Name: "Pinned off", CIDR: "192.0.2.10/32", Mode: model.ModeOff},
			{Name: "Learned off", CIDR: "192.0.2.11/32", Mode: model.ModeOff},
			{Name: "LAN", CIDR: "192.0.2.0/24", Mode: model.ModeFull, Target: model.TargetDirect},
		},
		Clients: []model.Client{
			{Name: "Pinned", MAC: pinnedMAC, IP: "192.0.2.10"},
			{Name: "Learned", MAC: learnedMAC},
		},
	}
	cfg.Defaults()
	out, err := Compile(Input{
		Config:      cfg,
		NDMSMembers: map[string]bool{pinnedMAC: false, learnedMAC: false},
		Neighbors: devices.Neighbors{Unique: map[string]devices.ARPBinding{
			learnedMAC: {IP: netip.MustParseAddr("192.0.2.11")},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")}
	if !slices.Equal(out.Plan.Excluded, want) {
		t.Fatalf("Excluded = %v, want %v", out.Plan.Excluded, want)
	}
	active := netip.MustParsePrefix("192.0.2.0/24")
	if !slices.Contains(out.Plan.Sources, active) {
		t.Fatalf("overlapping active source missing from %v", out.Plan.Sources)
	}
	rules := out.Plan.Render()
	off := string(out.RuleSets[classOff+".json"])
	for _, ip := range want {
		if !strings.Contains(rules, "-s "+ip.String()+"/32 -j RETURN") {
			t.Errorf("firewall does not exclude %s:\n%s", ip, rules)
		}
		if !strings.Contains(off, ip.String()+"/32") {
			t.Errorf("Off class does not contain %s: %s", ip, off)
		}
	}
}
