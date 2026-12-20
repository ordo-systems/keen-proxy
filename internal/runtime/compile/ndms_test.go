package compile

import (
	"bytes"
	"context"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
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
		LAN:        model.LAN{Interface: "br0"},
		NDMSPolicy: "legacy",
		Networks:   []model.Network{{Name: "LAN", CIDR: "192.0.2.0/24", Mode: model.ModeFull, Target: model.TargetDirect}},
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
	members := map[string]string{
		namedMAC:   "legacy", // identity: follows NDMS Split
		pinnedMAC:  "",       // identity with a pinned IP: follows NDMS Off
		manualMAC:  "",       // explicit Full wins over NDMS Off
		targetMAC:  "legacy", // explicit target wins over NDMS Split
		unnamedMAC: "",       // identity: follows NDMS Off
	}
	plan := netfilter.Plan{}
	_, splitClasses := clientClasses(cfg)
	clients, _ := policies(Input{Config: cfg, Neighbors: neighbors, NDMSMembers: members}, &plan, splitClasses)
	want := map[netip.Addr]policy{
		netip.MustParseAddr("192.0.2.11"): {source: netip.MustParsePrefix("192.0.2.11/32"), mode: model.ModeSplit, target: model.TargetDirect, class: classSplit},
		netip.MustParseAddr("192.0.2.12"): {source: netip.MustParsePrefix("192.0.2.12/32"), mode: model.ModeOff, target: model.TargetDirect},
		netip.MustParseAddr("192.0.2.13"): {source: netip.MustParsePrefix("192.0.2.13/32"), mode: model.ModeFull, target: model.TargetDirect},
		netip.MustParseAddr("192.0.2.14"): {source: netip.MustParsePrefix("192.0.2.14/32"), mode: model.ModeFull, target: model.TargetDirect},
		netip.MustParseAddr("192.0.2.15"): {source: netip.MustParsePrefix("192.0.2.15/32"), mode: model.ModeOff, target: model.TargetDirect},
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
	legacy, _ := policies(Input{Config: cfg, Neighbors: neighbors}, &legacyPlan, splitClasses)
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
		NDMSMembers: map[string]string{pinnedMAC: "", learnedMAC: ""},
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

func TestNDMSScopedProfilesRouteOnlyAssignedGroups(t *testing.T) {
	cfg, err := model.Parse([]byte(`
intercept: {mode: tproxy}
geoip: {databases: [{id: runetfreedom-ru, enabled: true}, {id: dbip, enabled: true}]}
connections:
  - {id: first, type: link, link: "socks5://203.0.113.1:1080"}
  - {id: second, type: link, link: "socks5://203.0.113.2:1080"}
ndms_profiles:
  - {id: "../web"}
  - {id: whole-lan, all_groups: true}
  - {id: unassigned}
  - {id: media}
groups:
  - {name: Country, target: second, countries: [RU], ndms_profiles: [media]}
  - {name: Category, target: second, categories: [test-category]}
  - {name: First, target: first, entries: [example.com], ndms_profiles: ["../web"]}
  - {name: Second, target: second, entries: [video.example.com], ndms_profiles: ["../web", media]}
  - {name: Media ports, target: second, udp_ports: ["3478", "50000-50100"], ndms_profiles: [media]}
  - {name: TLD, target: first, entries: ["*.ru"], ndms_profiles: ["../web"]}
  - {name: Global block, target: block, entries: [ads.test]}
  - {name: Category block, target: block, categories: [blocked-category]}
networks:
  - {name: LAN, cidr: 192.0.2.0/24, mode: split}
clients:
  - {name: Manual, mac: "02:00:00:00:00:05", mode: split}
`))
	if err != nil {
		t.Fatal(err)
	}
	const (
		webMAC   = "02:00:00:00:00:01"
		mediaMAC = "02:00:00:00:00:02"
		allMAC   = "02:00:00:00:00:03"
		offMAC   = "02:00:00:00:00:04"
		manual   = "02:00:00:00:00:05"
		emptyMAC = "02:00:00:00:00:06"
		webIP    = "192.0.2.11"
		mediaIP  = "192.0.2.12"
		allIP    = "192.0.2.13"
		offIP    = "192.0.2.14"
		manualIP = "192.0.2.15"
		emptyIP  = "192.0.2.16"
		otherIP  = "192.0.2.17"
	)
	dir := t.TempDir()
	in := Input{
		Config:     cfg,
		RuleSetDir: dir,
		NDMSMembers: map[string]string{
			webMAC: "../web", mediaMAC: "media", allMAC: "whole-lan",
			offMAC: "", manual: "media", emptyMAC: "unassigned",
		},
		Neighbors: devices.Neighbors{Unique: map[string]devices.ARPBinding{
			webMAC:   {IP: netip.MustParseAddr(webIP)},
			mediaMAC: {IP: netip.MustParseAddr(mediaIP)},
			allMAC:   {IP: netip.MustParseAddr(allIP)},
			offMAC:   {IP: netip.MustParseAddr(offIP)},
			manual:   {IP: netip.MustParseAddr(manualIP)},
			emptyMAC: {IP: netip.MustParseAddr(emptyIP)},
		}},
	}
	out, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(out.Plan.Excluded, []netip.Addr{netip.MustParseAddr(offIP), netip.MustParseAddr(emptyIP)}) {
		t.Fatalf("firewall exclusions = %v, want the unmatched and unassigned clients", out.Plan.Excluded)
	}
	if split := out.RuleSets[classSplit+".json"]; !bytes.Contains(split, []byte(allIP+"/32")) || !bytes.Contains(split, []byte(manualIP+"/32")) {
		t.Fatalf("all-groups and manual Split must share the existing class: %s", split)
	}
	for name, ip := range map[string]string{"clients-profile-0.json": webIP, "clients-profile-3.json": mediaIP} {
		if !bytes.Contains(out.RuleSets[name], []byte(ip+"/32")) {
			t.Fatalf("%s does not contain %s", name, ip)
		}
	}
	if bytes.Contains(out.SingBox, []byte("../web")) {
		t.Fatal("opaque policy ID leaked into engine JSON")
	}
	noOverlay := in
	noOverlay.NDMSMembers = nil
	inactive, err := Compile(noOverlay)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(inactive.SingBox, out.SingBox) || !slices.Equal(slices.Sorted(maps.Keys(inactive.RuleSets)), slices.Sorted(maps.Keys(out.RuleSets))) {
		t.Fatal("membership changed the engine JSON or rule-set filenames")
	}

	const dnsCountryIP = "198.51.100.10"
	const dnsOnlyIP = "203.0.113.11"
	const blockIP = "203.0.113.12"
	const otherDest = "203.0.113.13"
	const categoryDest = "203.0.113.14"
	const blockedCategoryDest = "203.0.113.15"
	sets := maps.Clone(out.RuleSets)
	maps.Copy(sets, DNSRuleSets(cfg, map[string][]string{
		"www.example.ru": {dnsCountryIP, dnsOnlyIP},
		"ads.test":       {blockIP},
	}))
	sets["geoip-ru.json"] = CountryRuleSet([]netip.Prefix{netip.MustParsePrefix(dnsCountryIP + "/32")})
	sets["geocat-test-category.json"] = CountryRuleSet([]netip.Prefix{netip.MustParsePrefix(categoryDest + "/32")})
	sets["geocat-blocked-category.json"] = CountryRuleSet([]netip.Prefix{netip.MustParsePrefix(blockedCategoryDest + "/32")})
	for name, raw := range sets {
		if filepath.Base(name) != name {
			t.Fatalf("unsafe rule-set filename: %q", name)
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := engine.Context(context.Background())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, out.SingBox)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	rules := instance.Router().Rules()
	// Initialize matchers without opening listeners or making network requests.
	for _, r := range rules {
		if err := r.Start(); err != nil {
			t.Fatal(err)
		}
	}
	checkRoute := func(name string, md adapter.InboundContext, want string) {
		t.Run(name, func(t *testing.T) {
			got := opts.Route.Final
			for _, r := range rules {
				md.ResetRuleCache()
				if !adapter.IsFinalAction(r.Action()) || !r.Match(&md) {
					continue
				}
				got = r.Action().Type()
				if action, ok := r.Action().(*rule.RuleActionRoute); ok {
					got = action.Outbound
				}
				break
			}
			if got != want {
				t.Fatalf("route = %q, want %q", got, want)
			}
		})
	}
	for _, tc := range []struct {
		name, src, dest, host, want string
	}{
		{"web retains first rule", webIP, dnsCountryIP, "video.example.com", "first"},
		{"media skips unassigned first rule", mediaIP, otherDest, "video.example.com", "second"},
		{"media falls back to direct", mediaIP, otherDest, "www.example.com", "direct"},
		{"web uses TLD match", webIP, otherDest, "www.example.ru", "first"},
		{"web uses TLD DNS fallback", webIP, dnsOnlyIP, "", "first"},
		{"media skips TLD DNS fallback", mediaIP, dnsOnlyIP, "", "direct"},
		{"web does not use cache with SNI", webIP, dnsOnlyIP, "unrelated.test", "direct"},
		{"web DNS fallback precedes country for all groups", allIP, dnsCountryIP, "", "first"},
		{"media uses country match", mediaIP, dnsCountryIP, "", "second"},
		{"explicit split match beats earlier category route", manualIP, categoryDest, "www.example.com", "first"},
		{"category route applies without explicit group", manualIP, categoryDest, "", "second"},
		{"global category block beats explicit route", manualIP, blockedCategoryDest, "www.example.com", "reject"},
		{"web skips country match", webIP, dnsCountryIP, "unrelated.test", "direct"},
		{"global block applies to web", webIP, otherDest, "ads.test", "reject"},
		{"block group does not generate DNS IP fallback for media", mediaIP, blockIP, "", "direct"},
		{"all-groups uses first route", allIP, otherDest, "www.example.com", "first"},
		{"manual split still uses all groups", manualIP, otherDest, "www.example.com", "first"},
		{"unknown device follows network split", otherIP, otherDest, "www.example.com", "first"},
		{"known off bypasses network split", offIP, otherDest, "www.example.com", "direct"},
		{"unassigned profile bypasses network split", emptyIP, otherDest, "www.example.com", "direct"},
	} {
		checkRoute(tc.name, adapter.InboundContext{
			Source:      M.Socksaddr{Addr: netip.MustParseAddr(tc.src)},
			Destination: M.Socksaddr{Addr: netip.MustParseAddr(tc.dest)},
			Domain:      tc.host,
		}, tc.want)
	}
	for _, tc := range []struct {
		name, src, dest, host, network, want string
		port                                 uint16
	}{
		{"assigned profile matches UDP", mediaIP, otherDest, "", "udp", "second", 3478},
		{"other scoped profile does not match UDP", webIP, otherDest, "", "udp", "direct", 3478},
		{"all-groups profile matches UDP", allIP, otherDest, "", "udp", "second", 3478},
		{"manual split matches UDP", manualIP, otherDest, "", "udp", "second", 3478},
		{"unknown device follows network UDP rule", otherIP, otherDest, "", "udp", "second", 3478},
		{"off client skips UDP group", offIP, otherDest, "", "udp", "direct", 3478},
		{"adjacent port and matching source port miss", mediaIP, otherDest, "", "udp", "direct", 3477},
		{"lower endpoint matches", mediaIP, otherDest, "", "udp", "second", 50000},
		{"upper endpoint matches", mediaIP, otherDest, "", "udp", "second", 50100},
		{"TCP does not match", mediaIP, otherDest, "", "tcp", "direct", 3478},
		{"explicit domain before UDP wins", allIP, otherDest, "example.com", "udp", "first", 3478},
		{"UDP before explicit domain wins", allIP, otherDest, "example.ru", "udp", "second", 3478},
		{"global block still wins", mediaIP, otherDest, "ads.test", "udp", "reject", 3478},
		{"block group does not generate DNS IP fallback on UDP", mediaIP, blockIP, "", "udp", "second", 3478},
		{"private destination still bypasses", mediaIP, "10.1.2.3", "", "udp", "direct", 3478},
	} {
		checkRoute(tc.name, adapter.InboundContext{
			Source:      M.Socksaddr{Addr: netip.MustParseAddr(tc.src), Port: 3478},
			Destination: M.Socksaddr{Addr: netip.MustParseAddr(tc.dest), Port: tc.port},
			Domain:      tc.host,
			Network:     tc.network,
		}, tc.want)
	}
}
