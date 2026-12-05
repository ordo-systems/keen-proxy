package compile

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

func scopeCompileConfig(t *testing.T) *model.Config {
	t.Helper()
	cfg, err := model.Parse([]byte(`
lan: {interface: br0, wan: eth0, additional_interfaces: [br-work]}
dns: {upstreams: ["https://1.1.1.1/dns-query"]}
intercept: {mode: tproxy}
openwrt_scope:
  ingress: br-work
  group: Corporate
  dns_listen: "192.168.8.1:10593"
  dns_upstream: "udp://10.50.0.53:53"
  tcp_port: 10594
  reply_mark: 513
connections:
  - id: corporate-tunnel
    type: singbox
    outbound: {type: direct, bind_interface: wg-work}
groups:
  - {name: Corporate, target: corporate-tunnel, entries: [corp.example, shared.example, "10.50.0.0/24"]}
  - {name: Global block, target: block, entries: [blocked.corp.example]}
  - {name: Ordinary, target: direct, entries: [shared.example]}
networks:
  - {name: Home, cidr: 192.168.7.0/24, mode: split}
`))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestOpenWrtScopeSingleIngressRuleBudget(t *testing.T) {
	cfg := scopeCompileConfig(t)
	cfg.LAN.Interface = cfg.OpenWrtScope.Ingress
	cfg.LAN.AdditionalInterfaces = nil
	g := cfg.OpenWrtGroup()
	// Sparse single hosts stay distinct after canonicalization.
	for i := range model.MaxFirewallRules/2 + 1 {
		addr := netip.AddrFrom4([4]byte{10, 52, uint8(i >> 7), uint8(i << 1)})
		g.Entries = append(g.Entries, netip.PrefixFrom(addr, 32).String())
	}
	_, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	if !errors.Is(err, ErrIngressRuleBudget) {
		t.Fatalf("single-ingress scope exceeded the firewall rule budget: %v", err)
	}
}

func TestOpenWrtScopeRuntimeOutageKeepsOrdinaryIngress(t *testing.T) {
	cfg := scopeCompileConfig(t)
	cfg.Networks = append(cfg.Networks, model.Network{Name: "Work off", CIDR: "192.168.8.0/24", Mode: model.ModeOff})
	cfg.Clients = []model.Client{{MAC: "02:00:00:00:00:01", Mode: model.ModeSplit}}
	in := Input{Config: cfg, RuleSetDir: t.TempDir(), IngressInterfaces: cfg.LAN.IngressInterfaces()}
	const arp = "IP address HW type Flags HW address Mask Device\n192.168.8.12 0x1 0x2 02:00:00:00:00:01 * br-work\n"
	in.Neighbors = devices.ParseARP(strings.NewReader(arp), in.IngressInterfaces, true)
	active, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	in.IngressInterfaces = []string{cfg.LAN.Interface}
	if _, err := Compile(in); !errors.Is(err, ErrOpenWrtScopeTopology) {
		t.Fatalf("new activation should still reject an unavailable ingress: %v", err)
	}
	in.Neighbors = devices.Neighbors{} // the work ARP entry disappears with the ingress
	in.AcceptedScope = active.Plan.OpenWrtScope
	guarded, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if !guarded.Plan.ScopeGuardOnly || !slices.Equal(guarded.Plan.Interfaces, in.IngressInterfaces) ||
		!reflect.DeepEqual(guarded.Plan.OpenWrtScope, active.Plan.OpenWrtScope) {
		t.Fatalf("outage did not guard the work ingress while retaining ordinary ingress: %+v", guarded.Plan)
	}
	splitIP := netip.MustParseAddr("192.168.8.12")
	if slices.ContainsFunc(guarded.Plan.OpenWrtScope.ExcludedSources, func(p netip.Prefix) bool { return p.Contains(splitIP) }) {
		t.Fatal("lost ARP entry let the scoped SPLIT client bypass the guard")
	}
	if !bytes.Equal(guarded.SingBox, active.SingBox) {
		t.Fatal("scope outage alone changed the core configuration")
	}
}

func TestOpenWrtScopeRuntimeOverlapGuardsOnlyAcceptedScope(t *testing.T) {
	cfg := scopeCompileConfig(t)
	cfg.Clients = []model.Client{{IP: "192.168.8.12", Mode: model.ModeOff}}
	in := Input{Config: cfg, IngressInterfaces: cfg.LAN.IngressInterfaces()}
	active, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(active.Plan.OpenWrtScope.ExcludedSources) != 1 {
		t.Fatalf("missing accepted scope exclusion: %+v", active.Plan.OpenWrtScope)
	}
	in.AcceptedScope = active.Plan.OpenWrtScope
	in.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("10.50.0.4/32")}
	// A new runtime source projection must not replace the accepted exclusions
	// while the scope is guarded.
	cfg.Clients = nil
	guarded, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if !guarded.Plan.ScopeGuardOnly || !slices.Equal(guarded.Plan.ProtectedPrefixes, in.ProtectedPrefixes) ||
		!slices.Equal(guarded.Plan.Interfaces, in.IngressInterfaces) ||
		!reflect.DeepEqual(guarded.Plan.OpenWrtScope, active.Plan.OpenWrtScope) {
		t.Fatalf("guard disrupted ordinary ingress or changed accepted scope: %+v", guarded.Plan)
	}
	if bytes.Contains(guarded.SingBox, []byte(tagScopedTCPIn)) ||
		!bytes.Contains(guarded.SingBox, []byte(`"tag": "tcp-in"`)) {
		t.Fatalf("overlap did not keep an ordinary-only core: %s", guarded.SingBox)
	}
	in.AcceptedScope = nil
	if _, err := Compile(in); !errors.Is(err, ErrOpenWrtScopeTopology) {
		t.Fatalf("new activation should still reject protected overlap: %v", err)
	}
}

func TestOpenWrtScopedTCP(t *testing.T) {
	cfg := scopeCompileConfig(t)
	dir := t.TempDir()
	native := writeNativeRuleSet(t, dir, "shared", option.HeadlessRule{
		Type:           "default",
		DefaultOptions: option.DefaultHeadlessRule{DomainSuffix: []string{"corp.example"}},
	})
	cfg.NativeRuleSets = []model.NativeRuleSet{native}
	cfg.Groups[2].NativeRuleSets = []string{native.ID}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Compile(Input{Config: cfg, RuleSetDir: dir, NativeRuleSetDir: dir})
	if err != nil {
		t.Fatal(err)
	}

	var engineJSON struct {
		Inbounds []obj
		Route    struct {
			Rules []obj
			Sets  []obj `json:"rule_set"`
		}
	}
	if err := json.Unmarshal(out.SingBox, &engineJSON); err != nil {
		t.Fatal(err)
	}
	wantInbound := obj{
		"type": "tproxy", "tag": tagScopedTCPIn, "listen": "0.0.0.0", "listen_port": float64(10594),
		"network": "tcp", "bind_interface": "br-work", "routing_mark": float64(513),
	}
	if in := engineJSON.Inbounds; len(in) != 3 || !reflect.DeepEqual(in[2], wantInbound) {
		t.Fatalf("inbounds = %#v; want ordinary inbounds plus %#v", in, wantInbound)
	}
	if out.Plan.TCPPort == cfg.OpenWrtScope.TCPPort {
		t.Fatal("regular firewall plan points at the scoped listener")
	}

	rules := engineJSON.Route.Rules
	inbound := []any{tagScopedTCPIn}
	if len(rules) < 7 || rules[0]["action"] != "sniff" || !reflect.DeepEqual(rules[0]["inbound"], []any{tagTCPIn, tagUDPIn, tagScopedTCPIn}) {
		t.Fatalf("unexpected sniff rule or missing routes: %#v", rules)
	}
	blocks := []string{"group-1", DomainTag(cfg.Groups[1])}
	for i, tag := range blocks {
		r := rules[i+1]
		children, ok := r["rules"].([]any)
		if r["type"] != "logical" || r["mode"] != "and" || r["action"] != "reject" || !ok || len(children) != 2 || !reflect.DeepEqual(children[0], obj{"inbound": inbound}) {
			t.Fatalf("global block %s missing from scoped priority rules: %#v", tag, r)
		}
		raw, err := json.Marshal(children[1])
		if err != nil || !bytes.Contains(raw, []byte(`"`+tag+`"`)) {
			t.Fatalf("global block %s not referenced: %s (%v)", tag, raw, err)
		}
	}
	allow := len(blocks) + 1
	if rules[allow]["outbound"] != "corporate-tunnel" || !reflect.DeepEqual(rules[allow+1], obj{"inbound": inbound, "action": "reject"}) || rules[allow+2]["ip_is_private"] != true {
		t.Fatalf("expected scoped allow and catch-all reject before ordinary private bypass: %#v", rules[allow:])
	}
	for i, r := range rules {
		if i != allow && r["outbound"] == "corporate-tunnel" && !reflect.DeepEqual(r["rule_set"], []any{classFull + "corporate-tunnel"}) {
			t.Fatalf("unexpected unscoped group rule to corporate target: %#v", r)
		}
	}

	scopedTag, ordinaryTag := DomainTag(cfg.Groups[0]), DomainTag(cfg.Groups[2])
	var tags []string
	for _, set := range engineJSON.Route.Sets {
		tags = append(tags, set["tag"].(string))
	}
	if slices.Contains(tags, "group-0") || slices.Contains(tags, scopedTag) || !slices.Contains(tags, "group-2") || !slices.Contains(tags, ordinaryTag) {
		t.Fatalf("scoped group leaked or ordinary tags changed: %v", tags)
	}
	if got := DomainNames(cfg); !slices.Equal(got, []string{"blocked.corp.example", "shared.example"}) || MatchesDomain(cfg, "host.corp.example") || !MatchesDomain(cfg, "host.shared.example") {
		t.Fatalf("unexpected ordinary DNS matching: roots = %v", got)
	}
	cached := DNSRuleSets(cfg, map[string][]string{"host.corp.example": {"10.50.0.10"}, "host.shared.example": {"203.0.113.42"}})
	if _, ok := cached[scopedTag+".json"]; ok || !bytes.Contains(cached[ordinaryTag+".json"], []byte("203.0.113.42/32")) {
		t.Fatalf("scoped cache leaked or ordinary DNS cache disappeared: %v", cached)
	}

	for name, raw := range out.RuleSets {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := engine.Context(t.Context())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, out.SingBox)
	if err != nil {
		t.Fatalf("sing-box could not parse configuration: %v", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("sing-box rejected configuration: %v", err)
	}
	t.Cleanup(func() { _ = instance.Close() })

	route, err := rule.NewRule(ctx, log.NewNOPFactory().Logger(), opts.Route.Rules[allow], true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, in, domain, destination string
		want                          bool
	}{
		{"both", tagScopedTCPIn, "host.corp.example", "10.50.0.10:443", true},
		{"suffix only", tagScopedTCPIn, "host.corp.example", "10.51.0.10:443", false},
		{"CIDR only", tagScopedTCPIn, "unrelated.example", "10.50.0.10:443", false},
		{"no sniffed domain", tagScopedTCPIn, "", "10.50.0.10:443", false},
		{"ordinary TCP inlet", tagTCPIn, "host.corp.example", "10.50.0.10:443", false},
		{"ordinary UDP inlet", tagUDPIn, "host.corp.example", "10.50.0.10:443", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := adapter.InboundContext{Inbound: tc.in, Domain: tc.domain, Destination: M.ParseSocksaddr(tc.destination)}
			if got := route.Match(&meta); got != tc.want {
				t.Fatalf("sing-box match = %v; want %v", got, tc.want)
			}
		})
	}
}

func TestOpenWrtScopePlanTopology(t *testing.T) {
	cfg := scopeCompileConfig(t)
	g := cfg.OpenWrtGroup()
	g.Entries = append(g.Entries, "10.50.0.80", "172.20.2.7/24", "10.90.0.0/16")
	g.DisabledEntries = []string{"10.90.0.0/16"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	want := &netfilter.OpenWrtScopePlan{
		Ingress: "br-work", DNSListen: netip.MustParseAddrPort("192.168.8.1:10593"),
		TCPPort: 10594, ReplyMark: 513,
		Destinations: []netip.Prefix{netip.MustParsePrefix("10.50.0.0/24"), netip.MustParsePrefix("172.20.2.0/24")},
	}
	for _, tt := range []struct {
		name, protected, wantErr string
		eligible                 []string
	}{
		{name: "compile-only"},
		{name: "tunnel next to local address", eligible: []string{"br0", "br-work"}, protected: "10.50.1.1/32"},
		{name: "inactive destination stays protected", eligible: []string{"br-work"}, protected: "10.90.0.0/16"},
		{name: "missing ingress", eligible: []string{"br0"}, wantErr: `ingress "br-work" is not an eligible IPv4 client interface`},
		{name: "no live eligible ingress", eligible: []string{}, wantErr: `ingress "br-work" is not an eligible IPv4 client interface`},
		{name: "connected LAN overlap", eligible: []string{"br-work"}, protected: "10.50.0.0/16", wantErr: "destination 10.50.0.0/24 overlaps protected prefix 10.50.0.0/16"},
		{name: "router local exception", eligible: []string{"br-work"}, protected: "10.50.0.1/32", wantErr: "destination 10.50.0.0/24 overlaps protected prefix 10.50.0.1/32"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := Input{Config: cfg, IngressInterfaces: tt.eligible}
			if tt.protected != "" {
				in.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix(tt.protected)}
			}
			out, err := Compile(in)
			if tt.wantErr != "" {
				if !errors.Is(err, ErrOpenWrtScopeTopology) || !strings.Contains(err.Error(), tt.wantErr) || out.Plan.OpenWrtScope != nil {
					t.Fatalf("want no plan and %q, got %+v, %v", tt.wantErr, out.Plan.OpenWrtScope, err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(out.Plan.OpenWrtScope, want) {
				t.Fatalf("scope plan = %+v, %v; want %+v", out.Plan.OpenWrtScope, err, want)
			}
		})
	}
}

func TestOpenWrtScopePlanSourcePrecedence(t *testing.T) {
	cfg := scopeCompileConfig(t)
	cfg.Networks = append(cfg.Networks,
		model.Network{Name: "Work split", CIDR: "192.168.8.128/25", Mode: model.ModeSplit},
		model.Network{Name: "Work off", CIDR: "192.168.8.0/24", Mode: model.ModeOff},
		model.Network{Name: "Work full", CIDR: "192.168.9.0/24", Mode: model.ModeFull, Target: "corporate-tunnel"},
	)
	cfg.Clients = []model.Client{
		{MAC: "02:00:00:00:00:01", IP: "192.168.8.12", Mode: model.ModeSplit},
		{MAC: "02:00:00:00:00:02", IP: "192.168.8.129", Mode: model.ModeFull, Target: "corporate-tunnel"},
		{MAC: "02:00:00:00:00:03", IP: "192.168.8.130", Mode: model.ModeOff},
		{MAC: "02:00:00:00:00:04", Mode: model.ModeOff},
		{MAC: "02:00:00:00:00:05", Mode: model.ModeOff},
		{MAC: "02:00:00:00:00:06", Mode: model.ModeFull, Target: "corporate-tunnel"},
		{MAC: "02:00:00:00:00:07", Mode: model.ModeSplit},
	}
	cfg.DNS.BypassSources = []string{"192.168.8.134", "192.168.8.131"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	const arp = `IP address HW type Flags HW address Mask Device
192.168.8.131 0x1 0x2 02:00:00:00:00:04 * br-work
192.168.8.132 0x1 0x2 02:00:00:00:00:05 * br0
192.168.8.133 0x1 0x2 02:00:00:00:00:06 * br-work
192.168.8.13 0x1 0x2 02:00:00:00:00:07 * br-work
`
	in := Input{Config: cfg, Neighbors: devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)}
	out, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	scope := out.Plan.OpenWrtScope
	for _, tt := range []struct {
		ip       string
		excluded bool
	}{
		{"192.168.8.10", true},   // first matching OFF network
		{"192.168.8.12", false},  // pinned SPLIT overrides OFF
		{"192.168.8.13", false},  // learned SPLIT overrides OFF
		{"192.168.8.129", true},  // pinned FULL overrides SPLIT
		{"192.168.8.130", true},  // pinned OFF overrides SPLIT
		{"192.168.8.131", true},  // learned OFF matches the scope ingress
		{"192.168.8.132", false}, // OFF learned only on another ingress
		{"192.168.8.133", true},  // learned FULL overrides SPLIT
		{"192.168.8.134", false}, // DNS bypass is not an application exclusion
		{"192.168.8.150", false}, // first matching SPLIT network precedes OFF
		{"192.168.9.50", true},   // FULL network
		{"192.168.10.50", false},
	} {
		ip := netip.MustParseAddr(tt.ip)
		got := slices.ContainsFunc(scope.ExcludedSources, func(p netip.Prefix) bool { return p.Contains(ip) })
		if got != tt.excluded {
			t.Errorf("scope application exclusion for %s = %v; want %v", ip, got, tt.excluded)
		}
	}
	if got := out.Plan.DNSBypassSources; !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.168.8.134"), netip.MustParseAddr("192.168.8.131")}) {
		t.Fatalf("DNS bypass sources = %v", got)
	}
	recompiled, err := Compile(in)
	if err != nil || !reflect.DeepEqual(recompiled, out) {
		t.Fatalf("scope artifacts not deterministic: %v", err)
	}
	in.Config = cfg.Clone()
	in.Config.OpenWrtScope = nil
	ordinary, err := Compile(in)
	out.Plan.OpenWrtScope = nil
	if err != nil || !reflect.DeepEqual(out.Plan, ordinary.Plan) {
		t.Fatalf("scope changed ordinary firewall inputs: %+v, %+v, %v", out.Plan, ordinary.Plan, err)
	}
}
