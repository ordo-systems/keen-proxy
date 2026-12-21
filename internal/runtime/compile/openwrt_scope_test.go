package compile

import (
	"encoding/json"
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
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	require.NoError(t, err)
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
	require.ErrorIs(t, err, ErrIngressRuleBudget, "single-ingress scope exceeded the firewall rule budget")
}

func TestOpenWrtScopeRuntimeOutageKeepsOrdinaryIngress(t *testing.T) {
	cfg := scopeCompileConfig(t)
	cfg.Networks = append(cfg.Networks, model.Network{Name: "Work off", CIDR: "192.168.8.0/24", Mode: model.ModeOff})
	cfg.Clients = []model.Client{{MAC: "02:00:00:00:00:01", Mode: model.ModeSplit}}
	in := Input{Config: cfg, RuleSetDir: t.TempDir(), IngressInterfaces: cfg.LAN.IngressInterfaces()}
	const arp = "IP address HW type Flags HW address Mask Device\n192.168.8.12 0x1 0x2 02:00:00:00:00:01 * br-work\n"
	in.Neighbors = devices.ParseARP(strings.NewReader(arp), in.IngressInterfaces, true)
	active, err := Compile(in)
	require.NoError(t, err)
	in.IngressInterfaces = []string{cfg.LAN.Interface}
	_, err = Compile(in)
	require.ErrorIs(t, err, ErrOpenWrtScopeTopology, "new activation should still reject an unavailable ingress")
	in.Neighbors = devices.Neighbors{} // the work ARP entry disappears with the ingress
	in.AcceptedScope = active.Plan.OpenWrtScope
	guarded, err := Compile(in)
	require.NoError(t, err)
	require.True(t, guarded.Plan.ScopeGuardOnly, "outage did not guard the work ingress while retaining ordinary ingress: %+v", guarded.Plan)
	require.Equal(t, in.IngressInterfaces, guarded.Plan.Interfaces, "outage did not guard the work ingress while retaining ordinary ingress: %+v", guarded.Plan)
	require.Equal(t, active.Plan.OpenWrtScope, guarded.Plan.OpenWrtScope, "outage did not guard the work ingress while retaining ordinary ingress: %+v", guarded.Plan)
	splitIP := netip.MustParseAddr("192.168.8.12")
	require.False(t, slices.ContainsFunc(guarded.Plan.OpenWrtScope.ExcludedSources, func(p netip.Prefix) bool { return p.Contains(splitIP) }),
		"lost ARP entry let the scoped SPLIT client bypass the guard")
	require.Equal(t, active.SingBox, guarded.SingBox, "scope outage alone changed the core configuration")
}

func TestOpenWrtScopeRuntimeOverlapGuardsOnlyAcceptedScope(t *testing.T) {
	cfg := scopeCompileConfig(t)
	cfg.Clients = []model.Client{{IP: "192.168.8.12", Mode: model.ModeOff}}
	in := Input{Config: cfg, IngressInterfaces: cfg.LAN.IngressInterfaces()}
	active, err := Compile(in)
	require.NoError(t, err)
	require.Len(t, active.Plan.OpenWrtScope.ExcludedSources, 1, "missing accepted scope exclusion: %+v", active.Plan.OpenWrtScope)
	in.AcceptedScope = active.Plan.OpenWrtScope
	in.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("10.50.0.4/32")}
	// A new runtime source projection must not replace the accepted exclusions
	// while the scope is guarded.
	cfg.Clients = nil
	guarded, err := Compile(in)
	require.NoError(t, err)
	require.True(t, guarded.Plan.ScopeGuardOnly, "guard disrupted ordinary ingress or changed accepted scope: %+v", guarded.Plan)
	require.Equal(t, in.ProtectedPrefixes, guarded.Plan.ProtectedPrefixes, "guard disrupted ordinary ingress or changed accepted scope: %+v", guarded.Plan)
	require.Equal(t, in.IngressInterfaces, guarded.Plan.Interfaces, "guard disrupted ordinary ingress or changed accepted scope: %+v", guarded.Plan)
	require.Equal(t, active.Plan.OpenWrtScope, guarded.Plan.OpenWrtScope, "guard disrupted ordinary ingress or changed accepted scope: %+v", guarded.Plan)
	require.NotContains(t, string(guarded.SingBox), tagScopedTCPIn, "overlap did not keep an ordinary-only core")
	require.Contains(t, string(guarded.SingBox), `"tag": "tcp-in"`, "overlap did not keep an ordinary-only core")
	in.AcceptedScope = nil
	_, err = Compile(in)
	require.ErrorIs(t, err, ErrOpenWrtScopeTopology, "new activation should still reject protected overlap")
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
	require.NoError(t, cfg.Validate())
	out, err := Compile(Input{Config: cfg, RuleSetDir: dir, NativeRuleSetDir: dir})
	require.NoError(t, err)

	var engineJSON struct {
		Inbounds []obj
		Route    struct {
			Rules []obj
			Sets  []obj `json:"rule_set"`
		}
	}
	require.NoError(t, json.Unmarshal(out.SingBox, &engineJSON))
	wantInbound := obj{
		"type": "tproxy", "tag": tagScopedTCPIn, "listen": "0.0.0.0", "listen_port": float64(10594),
		"network": "tcp", "bind_interface": "br-work", "routing_mark": float64(513),
	}
	require.Len(t, engineJSON.Inbounds, 3, "want ordinary inbounds plus %#v", wantInbound)
	require.Equal(t, wantInbound, engineJSON.Inbounds[2], "scoped inbound")
	require.NotEqual(t, cfg.OpenWrtScope.TCPPort, out.Plan.TCPPort, "regular firewall plan points at the scoped listener")

	rules := engineJSON.Route.Rules
	inbound := []any{tagScopedTCPIn}
	require.GreaterOrEqual(t, len(rules), 7, "unexpected sniff rule or missing routes: %#v", rules)
	require.Equal(t, "sniff", rules[0]["action"], "unexpected sniff rule or missing routes: %#v", rules)
	require.Equal(t, []any{tagTCPIn, tagUDPIn, tagScopedTCPIn}, rules[0]["inbound"], "unexpected sniff rule or missing routes: %#v", rules)
	blocks := []string{"group-1"}
	for i, tag := range blocks {
		r := rules[i+1]
		children, ok := r["rules"].([]any)
		require.Equal(t, "logical", r["type"], "global block %s missing from scoped priority rules: %#v", tag, r)
		require.Equal(t, "and", r["mode"], "global block %s missing from scoped priority rules: %#v", tag, r)
		require.Equal(t, "reject", r["action"], "global block %s missing from scoped priority rules: %#v", tag, r)
		require.True(t, ok, "global block %s missing from scoped priority rules: %#v", tag, r)
		require.Len(t, children, 2, "global block %s missing from scoped priority rules: %#v", tag, r)
		require.Equal(t, obj{"inbound": inbound}, children[0], "global block %s missing from scoped priority rules: %#v", tag, r)
		raw, err := json.Marshal(children[1])
		require.NoError(t, err, "global block %s not referenced", tag)
		require.Contains(t, string(raw), `"`+tag+`"`, "global block %s not referenced", tag)
	}
	allow := len(blocks) + 1
	require.Equal(t, "corporate-tunnel", rules[allow]["outbound"], "expected scoped allow and catch-all reject before ordinary private bypass: %#v", rules[allow:])
	require.Equal(t, obj{"inbound": inbound, "action": "reject"}, rules[allow+1], "expected scoped allow and catch-all reject before ordinary private bypass: %#v", rules[allow:])
	require.Equal(t, true, rules[allow+2]["ip_is_private"], "expected scoped allow and catch-all reject before ordinary private bypass: %#v", rules[allow:])
	for i, r := range rules {
		if i != allow && r["outbound"] == "corporate-tunnel" {
			require.Equal(t, []any{classFull + "corporate-tunnel"}, r["rule_set"], "unexpected unscoped group rule to corporate target: %#v", r)
		}
	}

	scopedTag, ordinaryTag := DomainTag(cfg.Groups[0]), DomainTag(cfg.Groups[2])
	var tags []string
	for _, set := range engineJSON.Route.Sets {
		tags = append(tags, set["tag"].(string))
	}
	require.NotContains(t, tags, "group-0", "scoped group leaked or ordinary tags changed")
	require.NotContains(t, tags, scopedTag, "scoped group leaked or ordinary tags changed")
	require.Contains(t, tags, "group-2", "scoped group leaked or ordinary tags changed")
	require.Contains(t, tags, ordinaryTag, "scoped group leaked or ordinary tags changed")
	require.Equal(t, []string{"shared.example"}, DomainNames(cfg), "unexpected ordinary DNS matching")
	require.False(t, MatchesDomain(cfg, "host.corp.example"), "unexpected ordinary DNS matching")
	require.True(t, MatchesDomain(cfg, "host.shared.example"), "unexpected ordinary DNS matching")
	cached := DNSRuleSets(cfg, map[string][]string{"host.corp.example": {"10.50.0.10"}, "host.shared.example": {"203.0.113.42"}})
	require.NotContains(t, cached, scopedTag+".json", "scoped cache leaked")
	require.Contains(t, string(cached[ordinaryTag+".json"]), "203.0.113.42/32", "ordinary DNS cache disappeared")

	for name, raw := range out.RuleSets {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), raw, 0o600))
	}
	ctx := engine.Context(t.Context())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, out.SingBox)
	require.NoError(t, err, "sing-box could not parse configuration")
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	require.NoError(t, err, "sing-box rejected configuration")
	t.Cleanup(func() { _ = instance.Close() })

	route, err := rule.NewRule(ctx, log.NewNOPFactory().Logger(), opts.Route.Rules[allow], true)
	require.NoError(t, err)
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
			require.Equal(t, tc.want, route.Match(&meta), "sing-box match")
		})
	}
}

func TestOpenWrtScopePlanTopology(t *testing.T) {
	cfg := scopeCompileConfig(t)
	g := cfg.OpenWrtGroup()
	g.Entries = append(g.Entries, "10.50.0.80", "172.20.2.7/24", "10.90.0.0/16")
	g.DisabledEntries = []string{"10.90.0.0/16"}
	require.NoError(t, cfg.Validate())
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
				require.ErrorIs(t, err, ErrOpenWrtScopeTopology, "want no plan and %q", tt.wantErr)
				require.ErrorContains(t, err, tt.wantErr)
				require.Nil(t, out.Plan.OpenWrtScope, "want no plan and %q", tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, want, out.Plan.OpenWrtScope, "scope plan")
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
	require.NoError(t, cfg.Validate())
	const arp = `IP address HW type Flags HW address Mask Device
192.168.8.131 0x1 0x2 02:00:00:00:00:04 * br-work
192.168.8.132 0x1 0x2 02:00:00:00:00:05 * br0
192.168.8.133 0x1 0x2 02:00:00:00:00:06 * br-work
192.168.8.13 0x1 0x2 02:00:00:00:00:07 * br-work
`
	in := Input{Config: cfg, Neighbors: devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)}
	out, err := Compile(in)
	require.NoError(t, err)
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
		assert.Equal(t, tt.excluded, got, "scope application exclusion for %s", ip)
	}
	require.Equal(t, []netip.Addr{netip.MustParseAddr("192.168.8.134"), netip.MustParseAddr("192.168.8.131")}, out.Plan.DNSBypassSources, "DNS bypass sources")
	recompiled, err := Compile(in)
	require.NoError(t, err, "scope artifacts not deterministic")
	require.Equal(t, out, recompiled, "scope artifacts not deterministic")
	in.Config = cfg.Clone()
	in.Config.OpenWrtScope = nil
	ordinary, err := Compile(in)
	require.NoError(t, err, "scope changed ordinary firewall inputs")
	out.Plan.OpenWrtScope = nil
	require.Equal(t, ordinary.Plan, out.Plan, "scope changed ordinary firewall inputs")
}

func TestCompileOpenWrtScopeProjectionRegression(t *testing.T) {
	newInput := func() Input {
		return Input{Config: &model.Config{
			OpenWrtScope: &model.OpenWrtScope{
				Ingress: "br-scope", Group: "Scope", DNSListen: "192.0.2.1:10593",
				TCPPort: 10594, ReplyMark: 513,
			},
			Groups: []model.Group{
				{Name: "Ordinary", Target: "ordinary", Entries: []string{"outside.example", "10.40.0.5"}},
				{Name: "Scope", Target: "work", Entries: []string{
					"10.30.0.9", " *.Zulu.Example. # comment", "10.20.0.2/31",
					"omit.example", "10.40.0.5/24", "alpha.example", "10.20.0.1/31", "zulu.example",
				}, DisabledEntries: []string{"*.OMIT.example.", "10.40.0.0/24"}},
			},
		}}
	}
	wantProjection := func(guard ScopeGuard) compiledOpenWrtScope {
		return compiledOpenWrtScope{
			plan: netfilter.OpenWrtScopePlan{
				Ingress: "br-scope", DNSListen: netip.MustParseAddrPort("192.0.2.1:10593"),
				TCPPort: 10594, ReplyMark: 513,
				Destinations: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/30"), netip.MustParsePrefix("10.30.0.9/32")},
			},
			domains: []string{"zulu.example", "alpha.example", "zulu.example"},
			target:  "work",
			guard:   guard,
		}
	}
	overlaps := []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24"), netip.MustParsePrefix("10.20.0.1/32")}
	disabledPrefix := netip.MustParsePrefix("10.40.0.0/24")
	accepted := func() *netfilter.OpenWrtScopePlan {
		return &netfilter.OpenWrtScopePlan{
			Ingress:         "br-old",
			Destinations:    []netip.Prefix{netip.MustParsePrefix("10.91.0.0/24")},
			ExcludedSources: []netip.Prefix{netip.MustParsePrefix("192.0.2.8/32")},
		}
	}

	for _, tt := range []struct {
		name        string
		configure   func(*Input)
		guard       ScopeGuard
		noScope     bool
		topologyErr bool
		diagnostic  string
	}{
		{name: "unknown topology and disabled destinations", configure: func(in *Input) {
			in.ProtectedPrefixes = []netip.Prefix{disabledPrefix}
		}},
		{name: "eligible ingress", configure: func(in *Input) {
			in.IngressInterfaces = []string{"br-other", "br-scope"}
		}},
		{name: "omitted scope ignores topology", noScope: true, configure: func(in *Input) {
			in.Config.OpenWrtScope = nil
			in.IngressInterfaces, in.ScopeGuard = []string{}, ScopeGuardDropTCP
		}},
		{name: "missing group precedes topology", diagnostic: "openwrt_scope: missing scoped group", configure: func(in *Input) {
			in.Config.OpenWrtScope.Group = "Missing"
			in.IngressInterfaces = []string{}
		}},
		{name: "empty topology precedes explicit guard and malformed entry", topologyErr: true,
			diagnostic: `ingress "br-scope" is not an eligible IPv4 client interface`, configure: func(in *Input) {
				in.IngressInterfaces, in.ScopeGuard = []string{}, ScopeGuardDropTCP
				in.Config.Groups[1].Entries = []string{"123"}
			}},
		{name: "explicit guard requires acceptance before parsing entries", topologyErr: true,
			diagnostic: "cannot guard an unaccepted scope", configure: func(in *Input) {
				in.IngressInterfaces, in.ScopeGuard = []string{"br-scope"}, ScopeGuardKeepTCP
				in.Config.Groups[1].Entries = []string{"123"}
			}},
		{name: "first malformed entry precedes protected overlap",
			diagnostic: `openwrt_scope.group: not a domain, IP, or subnet: "123"`, configure: func(in *Input) {
				in.Config.Groups[1].Entries = append(in.Config.Groups[1].Entries, "123", "456")
				in.ProtectedPrefixes = overlaps
			}},
		{name: "protected overlap rejects new scope in protected-prefix order", topologyErr: true,
			diagnostic: "destination 10.30.0.9/32 overlaps protected prefix 10.30.0.0/24", configure: func(in *Input) {
				in.ProtectedPrefixes = overlaps
			}},
		{name: "accepted outage keeps TCP", guard: ScopeGuardKeepTCP, configure: func(in *Input) {
			in.IngressInterfaces, in.AcceptedScope = []string{"br-other"}, accepted()
		}},
		{name: "accepted outage preserves explicit drop", guard: ScopeGuardDropTCP, configure: func(in *Input) {
			in.IngressInterfaces, in.AcceptedScope, in.ScopeGuard = []string{}, accepted(), ScopeGuardDropTCP
		}},
		{name: "explicit keep works for eligible accepted ingress", guard: ScopeGuardKeepTCP, configure: func(in *Input) {
			in.IngressInterfaces, in.AcceptedScope, in.ScopeGuard = []string{"br-scope"}, accepted(), ScopeGuardKeepTCP
		}},
		{name: "accepted overlap overrides keep", guard: ScopeGuardDropTCP, configure: func(in *Input) {
			in.AcceptedScope, in.ScopeGuard, in.ProtectedPrefixes = accepted(), ScopeGuardKeepTCP, overlaps
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := newInput()
			tt.configure(&in)
			got, err := compileOpenWrtScope(in)
			if tt.diagnostic != "" {
				require.Nil(t, got, "want no scope and diagnostic %q (topology=%t)", tt.diagnostic, tt.topologyErr)
				require.ErrorContains(t, err, tt.diagnostic, "want diagnostic %q (topology=%t)", tt.diagnostic, tt.topologyErr)
				if tt.topologyErr {
					require.ErrorIs(t, err, ErrOpenWrtScopeTopology)
				} else {
					require.NotErrorIs(t, err, ErrOpenWrtScopeTopology)
				}
				return
			}
			if tt.noScope {
				require.NoError(t, err, "omitted scope returned an error")
				require.Nil(t, got, "omitted scope returned a plan")
				return
			}
			want := wantProjection(tt.guard)
			require.NoError(t, err)
			require.NotNil(t, got)
			require.Equal(t, want, *got, "scope")
		})
	}

	t.Run("no active entries yield nil domains and non-nil empty destinations", func(t *testing.T) {
		// The projection is characterized separately from model validation.
		in := newInput()
		in.Config.Groups[1].Disabled = true
		got, err := compileOpenWrtScope(in)
		want := wantProjection(ScopeGuardNone)
		want.domains, want.plan.Destinations = nil, []netip.Prefix{}
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Equal(t, want, *got, "empty scope")
	})

	t.Run("projection does not reorder or borrow inputs", func(t *testing.T) {
		in := newInput()
		in.AcceptedScope, in.ProtectedPrefixes = accepted(), append([]netip.Prefix(nil), overlaps...)
		got, err := compileOpenWrtScope(in)
		want := wantProjection(ScopeGuardDropTCP)
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Equal(t, want, *got, "scope")
		got.domains[0] = "changed.example"
		got.plan.Destinations[0] = disabledPrefix
		require.Equal(t, newInput().Config, in.Config, "compilation or changes to its result mutated the input")
		require.Equal(t, accepted(), in.AcceptedScope, "compilation or changes to its result mutated the input")
		require.Equal(t, overlaps, in.ProtectedPrefixes, "compilation or changes to its result mutated the input")
		again, err := compileOpenWrtScope(in)
		require.NoError(t, err)
		require.NotNil(t, again)
		require.Equal(t, want, *again, "recompiled scope")
	})
}
