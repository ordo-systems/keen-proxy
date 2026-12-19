package compile

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

func TestTProxyUDPSessionIsolation(t *testing.T) {
	for _, tc := range []struct {
		name, networkSource, clientSource, clientIP string
		want                                        option.UDPNATBehavior
	}{
		{name: "default source", want: option.UDPNATBehaviorEndpointIndependent},
		{name: "system source", networkSource: "system", want: option.UDPNATBehaviorEndpointIndependent},
		{name: "unresolved client", clientSource: "192.0.2.78", want: option.UDPNATBehaviorEndpointIndependent},
		{name: "bound client", clientSource: "192.0.2.78", clientIP: "198.51.100.42", want: option.UDPNATBehaviorAddressAndPortDependent},
		{name: "bound network", networkSource: "192.0.2.78", want: option.UDPNATBehaviorAddressAndPortDependent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := model.Config{
				Intercept: model.Intercept{Mode: model.InterceptTProxy},
				Networks:  []model.Network{{CIDR: "198.51.100.0/24", Mode: model.ModeSplit, DirectSourceIPv4: tc.networkSource}},
			}
			if tc.clientSource != "" {
				cfg.Clients = []model.Client{{MAC: "02:00:00:00:00:01", IP: tc.clientIP, Mode: model.ModeSplit, DirectSourceIPv4: tc.clientSource}}
			}
			cfg.Defaults()
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			out, err := Compile(Input{Config: &cfg, RuleSetDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			opts, err := sjson.UnmarshalExtendedContext[option.Options](engine.Context(context.Background()), out.SingBox)
			if err != nil {
				t.Fatal(err)
			}
			for _, in := range opts.Inbounds {
				if udp, ok := in.Options.(*option.TProxyInboundOptions); in.Tag == tagUDPIn && ok {
					if udp.UDPMapping != tc.want {
						t.Errorf("UDP mapping got %v, want %v", udp.UDPMapping, tc.want)
					}
					return
				}
			}
			t.Fatal("missing TPROXY UDP inbound")
		})
	}
}

func TestBoundClientMembershipUsesOnlyCoreGeneration(t *testing.T) {
	cfg, err := model.Parse([]byte(`
networks:
  - {cidr: 198.51.100.0/24, mode: split}
clients:
  - {mac: "02:00:00:00:00:01", mode: split, direct_source_ipv4: 192.0.2.78}
  - {mac: "02:00:00:00:00:02", mode: split, direct_source_ipv4: 192.0.2.79}
`))
	if err != nil {
		t.Fatal(err)
	}
	input := Input{Config: cfg, RuleSetDir: t.TempDir()}
	initial, err := Compile(input)
	if err != nil {
		t.Fatal(err)
	}
	if !initial.InlineClientRules || len(initial.DirectSourceTags) != 0 {
		t.Fatal("declared but unresolved client bindings need inline classes without unused outbounds")
	}
	compileAt := func(first, second string) Output {
		t.Helper()
		input.Neighbors = devices.Neighbors{Unique: map[string]devices.ARPBinding{
			"02:00:00:00:00:01": {IP: netip.MustParseAddr(first)},
			"02:00:00:00:00:02": {IP: netip.MustParseAddr(second)},
		}}
		out, err := Compile(input)
		if err != nil {
			t.Fatal(err)
		}
		for name := range out.RuleSets {
			if strings.HasPrefix(name, "clients-") {
				t.Errorf("bound update publishes watched client file %q", name)
			}
		}
		return out
	}
	bound := compileAt("198.51.100.33", "198.51.100.34")
	if bytes.Equal(initial.SingBox, bound.SingBox) {
		t.Error("learned bound client did not require a core generation swap")
	}
	before := directSourceTestRouter(t, bound)
	swapped := compileAt("198.51.100.34", "198.51.100.33")
	writeDirectSourceTestSets(t, input.RuleSetDir, swapped, nil)
	after := directSourceTestRouter(t, swapped)
	for _, step := range []struct {
		route func(string, string, string, string) (string, model.DirectSource)
		want  string
	}{
		{before, "192.0.2.78"},
		{after, "192.0.2.79"},
	} {
		if target, source := step.route("198.51.100.33", "", "203.0.113.10", "tcp"); target != "direct" || source.IPv4 != step.want {
			t.Fatalf("bound class transfer selected %s %+v, want Direct via %s", target, source, step.want)
		}
	}

	cfg.Clients[0].DirectSourceIPv4, cfg.Clients[1].DirectSourceIPv4 = "system", ""
	watched, err := Compile(input)
	if err != nil {
		t.Fatal(err)
	}
	input.Neighbors = devices.Neighbors{}
	unresolved, err := Compile(input)
	if err != nil {
		t.Fatal(err)
	}
	if watched.InlineClientRules || unresolved.InlineClientRules || !bytes.Equal(watched.SingBox, unresolved.SingBox) ||
		bytes.Equal(watched.RuleSets["clients-split.json"], unresolved.RuleSets["clients-split.json"]) {
		t.Fatal("ordinary configuration must update the watched client file without restarting")
	}
}

func TestDirectSourceConflictingResolvedClients(t *testing.T) {
	const (
		shared     = "198.51.100.42"
		unrelated  = "198.51.100.43"
		firstMAC   = "02:00:00:00:00:01"
		secondMAC  = "02:00:00:00:00:02"
		firstBind  = "192.0.2.78"
		secondBind = "192.0.2.79"
		public     = "203.0.113.10"
	)
	for _, tc := range []struct {
		name, first, second, want, wantBind string
		pinned, off, mixedMode              bool
	}{
		{name: "pinned bound, learned system", first: firstBind, second: "system", pinned: true, want: "reject"},
		{name: "pinned system, learned bound", first: "system", second: firstBind, pinned: true, want: "reject"},
		{name: "learned different bindings", first: firstBind, second: secondBind, want: "reject"},
		{name: "learned same binding", first: firstBind, second: firstBind, want: "direct", wantBind: firstBind},
		{name: "split and full proxy inherit same binding", pinned: true, mixedMode: true, want: "proxy"},
		{name: "learned no binding", second: "system", want: "direct"},
		{name: "OFF still bypasses", first: firstBind, second: secondBind, pinned: true, off: true, want: "direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := model.Config{
				Intercept: model.Intercept{Mode: model.InterceptTProxy},
				Clients: []model.Client{
					{MAC: firstMAC, Mode: model.ModeSplit, DirectSourceIPv4: tc.first},
					{MAC: secondMAC, Mode: model.ModeSplit, DirectSourceIPv4: tc.second},
					{MAC: "02:00:00:00:00:03", IP: unrelated, Mode: model.ModeSplit},
				},
				Groups: []model.Group{{Name: "Global block", Target: model.TargetBlock, Entries: []string{"ads.test"}}},
			}
			ip := netip.MustParseAddr(shared)
			neighbors := devices.Neighbors{Unique: map[string]devices.ARPBinding{
				secondMAC: {IP: ip},
			}}
			if tc.pinned {
				cfg.Clients[0].IP = shared
			} else {
				neighbors.Unique[firstMAC] = devices.ARPBinding{IP: ip}
			}
			if tc.off {
				cfg.Clients[0].Mode = model.ModeOff
			}
			if tc.mixedMode {
				cfg.Networks = []model.Network{{CIDR: shared + "/32", Mode: model.ModeSplit, DirectSourceIPv4: firstBind}}
				cfg.Connections = []model.Connection{{ID: "proxy", Type: model.ConnLink, Link: "socks5://203.0.113.1:1080"}}
				cfg.Clients[1].Mode, cfg.Clients[1].Target = model.ModeFull, "proxy"
			}
			cfg.Defaults()
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			out, err := Compile(Input{Config: &cfg, Neighbors: neighbors, RuleSetDir: dir})
			if err != nil {
				t.Fatalf("runtime address conflict must not reject the entire config: %v", err)
			}
			if !slices.Contains(out.Plan.Sources, netip.PrefixFrom(ip, 32)) ||
				slices.Contains(out.Plan.Excluded, ip) != tc.off {
				t.Fatalf("shared IPv4 not subject to the expected interception: %+v", out.Plan)
			}
			writeDirectSourceTestSets(t, dir, out, nil)
			route := directSourceTestRouter(t, out)
			for _, proto := range []string{"tcp", "udp"} {
				if got, src := route(shared, "", public, proto); got != tc.want || src != (model.DirectSource{IPv4: tc.wantBind}) {
					t.Errorf("%s from shared IPv4 gets %s %+v, want %s via %q", proto, got, src, tc.want, tc.wantBind)
				}
				if got, src := route(shared, "ads.test", "192.168.10.2", proto); got != "direct" || src != (model.DirectSource{}) {
					t.Errorf("%s private bypass gets %s %+v, want system Direct", proto, got, src)
				}
				if got, _ := route(shared, "ads.test", public, proto); got != "reject" {
					t.Errorf("%s global block gets %s, want reject", proto, got)
				}
				if got, src := route(unrelated, "", public, proto); got != "direct" || src != (model.DirectSource{}) {
					t.Errorf("%s from unrelated IPv4 gets %s %+v, want system Direct", proto, got, src)
				}
			}
		})
	}
}

func TestDirectSourceRoutes(t *testing.T) {
	cfg, err := model.Parse([]byte(`
intercept: {mode: tproxy}
dns: {bypass_sources: [198.51.100.33]}
ndms_profiles:
  - {id: bank}
connections:
  - {id: foreign, type: link, link: "socks5://203.0.113.1:1080"}
  - {id: ai, type: link, link: "socks5://203.0.113.2:1080", fallback: direct}
  - {id: "direct-source-192.0.2.78_2001:db8::90", type: link, link: "socks5://203.0.113.3:1080"}
groups:
  - {name: Direct, target: direct, entries: [bank.test], ndms_profiles: [bank]}
  - {name: Foreign, target: foreign, entries: [foreign.test, "203.0.113.50"]}
  - {name: AI, target: ai, entries: [ai.test]}
  - {name: Blocked, target: block, entries: [ads.test]}
  - {name: Country, target: foreign, countries: [RU]}
networks:
  - {name: LAN, cidr: 198.51.100.0/24, mode: split, direct_source_ipv4: 192.0.2.90, direct_source_ipv6: "2001:db8::90"}
  - {name: Roam, cidr: 198.18.0.0/24, mode: split, direct_source_ipv4: 192.0.2.95}
  - {name: Direct, cidr: 198.19.0.0/24, mode: full, target: direct, direct_source_ipv4: 192.0.2.99}
clients:
  - {mac: "02:00:00:00:00:01", mode: split, direct_source_ipv4: 192.0.2.78}
  - {mac: "02:00:00:00:00:02", ip: 198.51.100.40, mode: split, direct_source_ipv4: system, direct_source_ipv6: system}
  - {mac: "02:00:00:00:00:03", ip: 198.51.100.10, mode: "off", direct_source_ipv4: 192.0.2.67}
  - {mac: "02:00:00:00:00:04", ip: 198.20.0.10, mode: full, target: direct, direct_source_ipv4: 192.0.2.60}
  - {mac: "02:00:00:00:00:05", ip: 198.51.100.42, direct_source_ipv4: system}
  - {mac: "02:00:00:00:00:07", mode: split, direct_source_ipv4: 192.0.2.79}
`))
	if err != nil {
		t.Fatal(err)
	}
	input := Input{Config: cfg, RuleSetDir: t.TempDir()}
	initial, err := Compile(input)
	if err != nil {
		t.Fatal(err)
	}
	compileAt := func(first, second string) Output {
		t.Helper()
		input.Neighbors = devices.Neighbors{Unique: map[string]devices.ARPBinding{
			"02:00:00:00:00:01": {IP: netip.MustParseAddr(first)},
			"02:00:00:00:00:06": {IP: netip.MustParseAddr("198.51.100.43")},
			"02:00:00:00:00:07": {IP: netip.MustParseAddr(second)},
		}}
		input.NDMSMembers = map[string]string{"02:00:00:00:00:05": "bank", "02:00:00:00:00:06": "bank"}
		out, err := Compile(input)
		if err != nil {
			t.Fatal(err)
		}
		if !out.InlineClientRules || !slices.Equal(slices.Sorted(maps.Keys(initial.RuleSets)), slices.Sorted(maps.Keys(out.RuleSets))) {
			t.Fatal("resolving or moving a learned client changed the published file set")
		}
		return out
	}
	out := compileAt("198.51.100.33", "198.51.100.34")
	extraSets := DNSRuleSets(cfg, map[string][]string{
		"bank.test": {"203.0.113.18"},
	})
	extraSets["geoip-ru.json"] = CountryRuleSet([]netip.Prefix{netip.MustParsePrefix("203.0.113.18/31")})
	writeDirectSourceTestSets(t, input.RuleSetDir, initial, extraSets)
	initialRoute := directSourceTestRouter(t, initial)
	bound := model.DirectSource{IPv4: "192.0.2.78", IPv6: "2001:db8::90"}
	network := model.DirectSource{IPv4: "192.0.2.90", IPv6: "2001:db8::90"}
	assertBinding := func(route func(string, string, string, string) (string, model.DirectSource), ip string, want model.DirectSource) {
		t.Helper()
		if target, source := route(ip, "bank.test", "203.0.113.10", "tcp"); target != "direct" || source != want {
			t.Fatalf("route for %s = %s %+v, want Direct %+v", ip, target, source, want)
		}
	}
	assertBinding(initialRoute, "198.51.100.33", network)
	writeDirectSourceTestSets(t, input.RuleSetDir, out, extraSets)
	route := directSourceTestRouter(t, out)
	for _, tc := range []struct {
		name, src, host, dst, network, target string
		source                                model.DirectSource
	}{
		{"explicit TCP Direct beats later proxy IP rule", "198.51.100.33", "bank.test", "203.0.113.50", "tcp", "direct", bound},
		{"DNS fallback UDP Direct beats country", "198.51.100.33", "", "203.0.113.18", "udp", "direct", bound},
		{"country remains proxy", "198.51.100.33", "", "203.0.113.19", "udp", "foreign", model.DirectSource{}},
		{"split default", "198.51.100.33", "unmatched.test", "203.0.113.10", "udp", "direct", bound},
		{"bound private stays system", "198.51.100.33", "ads.test", "192.168.10.2", "tcp", "direct", model.DirectSource{}},
		{"foreign remains proxy", "198.51.100.33", "", "203.0.113.50", "udp", "foreign", model.DirectSource{}},
		{"AI remains proxy with bound fallback", "198.51.100.33", "ai.test", "203.0.113.10", "tcp", "ai", bound},
		{"system AI fallback stays system", "198.51.100.40", "ai.test", "203.0.113.10", "tcp", "ai", model.DirectSource{}},
		{"block remains reject", "198.51.100.33", "ads.test", "203.0.113.10", "tcp", "reject", model.DirectSource{}},
		{"client resets both families", "198.51.100.40", "bank.test", "203.0.113.10", "tcp", "direct", model.DirectSource{}},
		{"network default", "198.51.100.41", "bank.test", "203.0.113.10", "tcp", "direct", network},
		{"NDMS profile skips unassigned group and retains partial reset", "198.51.100.42", "foreign.test", "203.0.113.50", "tcp", "direct", model.DirectSource{IPv6: "2001:db8::90"}},
		{"NDMS-only host inherits network", "198.51.100.43", "bank.test", "203.0.113.10", "tcp", "direct", model.DirectSource{IPv4: "192.0.2.90", IPv6: "2001:db8::90"}},
		{"OFF stays system", "198.51.100.10", "foreign.test", "203.0.113.50", "udp", "direct", model.DirectSource{}},
		{"Full Direct network ignores proxy groups", "198.19.0.1", "foreign.test", "203.0.113.50", "udp", "direct", model.DirectSource{IPv4: "192.0.2.99"}},
		{"Full Direct client ignores proxy groups", "198.20.0.10", "foreign.test", "203.0.113.50", "tcp", "direct", model.DirectSource{IPv4: "192.0.2.60"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, source := route(tc.src, tc.host, tc.dst, tc.network)
			if target != tc.target || source != tc.source {
				t.Fatalf("route = %s %+v, want %s %+v", target, source, tc.target, tc.source)
			}
		})
	}
	rules := out.Plan.Render()
	for _, snippet := range []string{
		"-s 198.20.0.10/32 -p tcp -j REDIRECT",
		"-s 198.20.0.10/32 -p udp -j TPROXY",
		"-s 198.19.0.0/24 -p tcp -j REDIRECT",
		"-s 198.19.0.0/24 -p udp -j TPROXY",
		"-s 198.51.100.10/32 -j RETURN",
		"-s 198.51.100.33/32 -p udp -m udp --dport 53 -j RETURN",
	} {
		if !strings.Contains(rules, snippet) {
			t.Errorf("missing firewall rule %q", snippet)
		}
	}
	second := model.DirectSource{IPv4: "192.0.2.79", IPv6: "2001:db8::90"}
	assertBinding(route, "198.51.100.34", second)
	moved := compileAt("198.18.0.33", "198.51.100.33")
	if bytes.Equal(out.SingBox, moved.SingBox) {
		t.Fatal("transferring an address between bound classes must replace the core")
	}
	writeDirectSourceTestSets(t, input.RuleSetDir, moved, extraSets)
	// Candidate publication doesn't mutate the running class, and the same
	// address selects its new bound class immediately in the next core.
	assertBinding(route, "198.51.100.33", bound)
	movedRoute := directSourceTestRouter(t, moved)
	assertBinding(movedRoute, "198.51.100.33", second)
	assertBinding(movedRoute, "198.18.0.33", model.DirectSource{IPv4: "192.0.2.78"})
	assertBinding(movedRoute, "198.51.100.34", network)
}

func writeDirectSourceTestSets(t *testing.T, dir string, out Output, extraSets map[string][]byte) {
	t.Helper()
	sets := maps.Clone(out.RuleSets)
	maps.Copy(sets, extraSets)
	for name, raw := range sets {
		path := filepath.Join(dir, name)
		if previous, _ := os.ReadFile(path); bytes.Equal(previous, raw) {
			continue
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func directSourceTestRouter(t *testing.T, out Output) func(src, domain, dst, network string) (string, model.DirectSource) {
	t.Helper()
	var decoded struct {
		Outbounds []struct {
			Type      string   `json:"type"`
			Tag       string   `json:"tag"`
			IPv4      string   `json:"inet4_bind_address"`
			IPv6      string   `json:"inet6_bind_address"`
			Outbounds []string `json:"outbounds"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(out.SingBox, &decoded); err != nil {
		t.Fatal(err)
	}
	tags := map[string]bool{}
	for _, outbound := range decoded.Outbounds {
		if tags[outbound.Tag] {
			t.Fatalf("generated outbound collides with tag %q", outbound.Tag)
		}
		tags[outbound.Tag] = true
		binding := model.DirectSource{IPv4: outbound.IPv4, IPv6: outbound.IPv6}
		if binding != (model.DirectSource{}) && out.DirectSourceTags[outbound.Tag] != binding {
			t.Errorf("missing binding metadata for %q: %+v", outbound.Tag, out.DirectSourceTags[outbound.Tag])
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
	for _, spec := range opts.Route.RuleSet {
		tag := spec.Tag[0]
		if strings.HasPrefix(tag, boundClientClassPrefix) && (out.DirectClassBases[tag] == "" || spec.Type != "inline") {
			t.Errorf("bound class %q must be inline and identify its base: %q, %q", tag, spec.Type, out.DirectClassBases[tag])
		}
	}
	rules := instance.Router().Rules()
	for _, r := range rules {
		if err := r.Start(); err != nil {
			t.Fatal(err)
		}
	}
	return func(src, domain, dst, network string) (string, model.DirectSource) {
		md := adapter.InboundContext{
			Source:      M.Socksaddr{Addr: netip.MustParseAddr(src)},
			Destination: M.Socksaddr{Addr: netip.MustParseAddr(dst), Port: 80},
			Domain:      domain,
			Network:     network,
		}
		tag := opts.Route.Final
		for _, r := range rules {
			md.ResetRuleCache()
			if adapter.IsFinalAction(r.Action()) && r.Match(&md) {
				action, ok := r.Action().(*rule.RuleActionRoute)
				if !ok {
					return r.Action().Type(), model.DirectSource{}
				}
				tag = action.Outbound
				break
			}
		}
		for _, outbound := range decoded.Outbounds {
			if outbound.Tag != tag {
				continue
			}
			switch outbound.Type {
			case "direct":
				return "direct", model.DirectSource{IPv4: outbound.IPv4, IPv6: outbound.IPv6}
			case "selector":
				if len(outbound.Outbounds) == 2 && outbound.Outbounds[0] == "ai" {
					// Observe the authorized Direct member without changing DNS' selector.
					for _, fallback := range decoded.Outbounds {
						if fallback.Tag == outbound.Outbounds[1] && fallback.Type == "direct" {
							if fallback.Tag != "direct" && out.DirectSelectorHeads[outbound.Tag] != "ai" {
								t.Errorf("bound selector %q does not identify its logical head", outbound.Tag)
							}
							return "ai", model.DirectSource{IPv4: fallback.IPv4, IPv6: fallback.IPv6}
						}
					}
				}
			}
			break
		}
		return tag, model.DirectSource{}
	}
}
