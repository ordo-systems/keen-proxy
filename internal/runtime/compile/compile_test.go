package compile

import (
	"context"
	"encoding/json"
	"math"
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
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Keys are valid base64 encodings of 32 zero bytes; no real keys are needed.
const testYAML = `
lan: {interface: br0, wan: eth3}
dns: {upstreams: ["https://1.1.1.1/dns-query"]}
intercept: {mode: tproxy}
connections:
  - id: fi
    type: wireguard
    wireguard:
      private_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
      address: ["10.13.13.2/32"]
      mtu: 1408
      peer:
        endpoint: 203.0.113.10:42820
        public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        keepalive: 25
groups:
  - {name: Foreign, target: fi, entries: ["youtube.com", "149.154.160.0/20"]}
  - {name: Ads, target: block, entries: ["ads.example.com"]}
  - {name: Bank, target: direct, entries: ["bank.ru"]}
networks:
  - {name: Home, cidr: 192.168.7.0/24, mode: split, target: fi}
clients:
  - {name: Phone, mac: "02:00:00:00:00:10", mode: full, target: fi}
  - {name: Mac, mac: "aa:bb:cc:dd:ee:01", ip: 192.168.7.88, mode: "off"}
  - {name: Offline, mac: "aa:bb:cc:dd:ee:02", mode: full, target: fi}
`

func compileWith(t *testing.T, phone string) Output {
	t.Helper()
	cfg, err := model.Parse([]byte(testYAML))
	require.NoError(t, err)
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy", Neighbors: devices.Neighbors{
		Unique: map[string]devices.ARPBinding{"02:00:00:00:00:10": {IP: netip.MustParseAddr(phone)}},
	}})
	require.NoError(t, err)
	return out
}

func compileTest(t *testing.T) Output { return compileWith(t, "192.168.7.104") }

func TestLocalPresetIsNotARoutingRule(t *testing.T) {
	cfg, err := model.Parse([]byte(testYAML))
	require.NoError(t, err)
	const name = "local-preset-only.example"
	cfg.LocalPresets = []model.LocalPreset{{ID: "local-list", Name: "Local", Entries: []string{name}}}
	in := Input{Config: cfg, RuleSetDir: "/var/keenproxy"}
	local, err := Compile(in)
	require.NoError(t, err)
	assert.NotContains(t, string(local.SingBox), name, "an uninstalled local preset changed routing")
	cfg.Groups = append(cfg.Groups, model.Group{Name: "Local", Target: model.TargetBlock, Entries: cfg.LocalPresets[0].Entries})
	applied, err := Compile(in)
	require.NoError(t, err)
	assert.Contains(t, string(applied.SingBox), name, "copying the preset into a group did not produce a routing rule")
}

// sing-box must accept the schema, tag references, and WireGuard keys.
func TestSingBoxAcceptsConfig(t *testing.T) {
	out := compileTest(t)
	dir := t.TempDir()
	for name, raw := range out.RuleSets {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), raw, 0o600))
	}
	config := []byte(strings.ReplaceAll(string(out.SingBox), "/var/keenproxy/", dir+"/"))
	ctx := engine.Context(context.Background())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, config)
	require.NoError(t, err, "sing-box could not parse configuration:\n%s", out.SingBox)
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	require.NoError(t, err, "sing-box rejected configuration:\n%s", out.SingBox)
	instance.Close()
}

func TestRuleOrder(t *testing.T) {
	var cfg struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
			Final string           `json:"final"`
		} `json:"route"`
	}
	require.NoError(t, json.Unmarshal(compileTest(t).SingBox, &cfg))
	var got []string
	for _, r := range cfg.Route.Rules {
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), `"dns-`) {
			continue
		}
		dst := r["outbound"]
		if dst == nil {
			dst = r["action"]
		}
		sets := joinField(r["rule_set"])
		if sub, ok := r["rules"].([]any); ok { // logical AND
			var parts []string
			for _, x := range sub {
				parts = append(parts, joinField(x.(map[string]any)["rule_set"]))
			}
			sets = strings.Join(parts, "&")
		}
		got = append(got, joinField(r["source_ip_cidr"])+" "+sets+" → "+dst.(string))
	}
	want := []string{
		"  → sniff",
		"  → direct",                  // ip_is_private
		" group-1 → reject",           // blocking applies to every source
		" clients-off → direct",       // Mac is excluded from routing
		" clients-full-fi → fi",       // phone: full tunnel before network rules
		" clients-split&group-0 → fi", // clients using split routing
		" clients-split&group-2 → direct",
		" clients-split → direct",
		"192.168.7.0/24 group-0 → fi", // network: matching routing group
		"192.168.7.0/24 group-2 → direct",
		"192.168.7.0/24  → direct",
	}
	assert.Equal(t, want, got)
	assert.Equal(t, "direct", cfg.Route.Final)
}

func TestPlanFromModel(t *testing.T) {
	p := compileTest(t).Plan
	src := []string{}
	for _, s := range p.Sources {
		src = append(src, s.String())
	}
	assert.Equal(t, "192.168.7.104/32,192.168.7.0/24", strings.Join(src, ","))
	if assert.Len(t, p.Excluded, 1) {
		assert.Equal(t, "192.168.7.88", p.Excluded[0].String())
	}
	assert.Equal(t, uint16(5354), p.DNSPort)
	assert.Equal(t, []string{"br0"}, p.Interfaces)
	assert.Contains(t, p.Bypass, netip.MustParsePrefix("203.0.113.10/32"), "WireGuard server address must be in Bypass")
}

func TestCompileMultipleIngressInterfaces(t *testing.T) {
	yaml := strings.Replace(testYAML, "interface: br0", "interface: br0, additional_interfaces: [wg-home, br1]", 1)
	cfg, err := model.Parse([]byte(yaml))
	require.NoError(t, err)
	out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	require.NoError(t, err)
	assert.Equal(t, []string{"br0", "wg-home", "br1"}, out.Plan.Interfaces)
}

func TestCompileEligibleIngressScopesLearnedPolicies(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.20 0x1 0x2 02:00:00:00:00:02 * br1
`
	cfg := &model.Config{
		LAN:     model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Clients: []model.Client{{MAC: "02:00:00:00:00:02", Mode: model.ModeSplit}},
	}
	cfg.Defaults()
	neighbors := devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)
	out, err := Compile(Input{Config: cfg, Neighbors: neighbors, IngressInterfaces: []string{"br0"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"br0"}, out.Plan.Interfaces)
	assert.Empty(t, out.Plan.SourcesIngress, "learned policy on an ineligible ingress must not install")
	rules := out.Plan.Render()
	assert.NotContains(t, rules, "-i br1 ", "ineligible ingress received rules")
	assert.Contains(t, rules, "-A "+netfilter.ChainDNS+" -i br0 -p udp", "eligible ingress lost DNS interception")
}

func TestCompileNoEligibleIngressInstallsNothing(t *testing.T) {
	cfg := &model.Config{
		LAN:      model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Networks: []model.Network{{Name: "LAN", CIDR: "192.0.2.0/24", Mode: model.ModeSplit}},
	}
	cfg.Defaults()
	out, err := Compile(Input{Config: cfg, IngressInterfaces: []string{}})
	require.NoError(t, err)
	assert.Empty(t, out.Plan.Interfaces, "plan must keep source policy but no ingress")
	assert.NotZero(t, out.Plan.SourceCount(), "plan must keep source policy but no ingress")
	rules := out.Plan.Render()
	for _, forbidden := range []string{"-i ", "KEENPROXY_DNS -i", "REDIRECT --to-ports 7901", "TPROXY"} {
		assert.NotContains(t, rules, forbidden, "empty eligible ingress rendered %q", forbidden)
	}
}

func TestCompileRejectsResolvedIngressRuleOverflow(t *testing.T) {
	const mac = "02:00:00:00:00:99"
	neighbors := func(n int) devices.Neighbors {
		bindings := make([]devices.ARPBinding, n)
		for i := range bindings {
			bindings[i] = devices.ARPBinding{
				IP:        netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}),
				Interface: "br1",
			}
		}
		return devices.Neighbors{Multiple: map[string][]devices.ARPBinding{mac: bindings}}
	}
	cfg := &model.Config{
		LAN:       model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Intercept: model.Intercept{Mode: model.InterceptTProxy},
		Networks:  []model.Network{{Name: "Home", CIDR: "10.0.0.0/8", Mode: model.ModeSplit, Target: model.TargetDirect}},
		Clients:   []model.Client{{Name: "Off", MAC: mac, Mode: model.ModeOff}},
	}
	cfg.Defaults()
	require.NoError(t, cfg.Validate(), "configuration must pass the preliminary budget")

	// Multiple IPv4 addresses for one MAC on one interface stay within budget.
	out, err := Compile(Input{Config: cfg, Neighbors: neighbors(5400)})
	require.NoError(t, err, "plan within the budget must compile")
	assert.Len(t, out.Plan.ExcludedIngress, 5400, "resolved exclusions were truncated")

	// The same configuration can expand past the budget after address resolution.
	_, err = Compile(Input{Config: cfg, Neighbors: neighbors(5500)})
	require.ErrorContains(t, err, "firewall rule budget", "resolved plan over the budget must be rejected")
}

func TestCompileProtectedPrefixes(t *testing.T) {
	cfg, err := model.Parse([]byte(testYAML))
	require.NoError(t, err)
	protected := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.80/32")}
	out, err := Compile(Input{Config: cfg, ProtectedPrefixes: protected})
	require.NoError(t, err)
	assert.Equal(t, protected, out.Plan.ProtectedPrefixes, "protected destinations must be independent of source policies")
	assert.NotContains(t, out.Plan.Sources, protected[0], "protected destinations must be independent of source policies")
}

func TestCompileAmbiguousNeighbors(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:01"
	home := netip.MustParsePrefix("192.0.2.0/24")
	guest := netip.MustParsePrefix("198.51.100.0/24")
	homeIP := netip.MustParseAddr("192.0.2.10")
	guestIP := netip.MustParseAddr("198.51.100.20")
	offIP := netip.MustParseAddr("203.0.113.30")
	outsideIP := netip.MustParseAddr("10.0.0.40")
	staticIP := netip.MustParseAddr("192.0.2.50")
	neighbors := devices.Neighbors{Multiple: map[string][]devices.ARPBinding{mac: {
		{IP: outsideIP, Interface: "br0"},
		{IP: homeIP, Interface: "br0"},
		{IP: guestIP, Interface: "br1"},
		{IP: offIP, Interface: "br1"},
	}}}
	subnets := []netip.Prefix{home, guest}
	for _, tc := range []struct {
		name    string
		mode    model.Mode
		ip      string
		exclude []netip.Addr
		scoped  []netfilter.IngressSource
		sources []netip.Prefix
	}{
		{name: "off with overlapping subnets", mode: model.ModeOff, scoped: []netfilter.IngressSource{
			{IP: homeIP, Interface: "br0"}, {IP: guestIP, Interface: "br1"},
		}, sources: subnets},
		{name: "split", mode: model.ModeSplit, sources: subnets},
		{name: "full", mode: model.ModeFull, sources: subnets},
		{name: "inherit", mode: model.ModeInherit, sources: subnets},
		{name: "static off", mode: model.ModeOff, ip: staticIP.String(), exclude: []netip.Addr{staticIP}, sources: subnets},
		{name: "static split", mode: model.ModeSplit, ip: staticIP.String(), sources: []netip.Prefix{netip.PrefixFrom(staticIP, 32), home, guest}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &model.Config{
				LAN: model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
				Networks: []model.Network{
					{CIDR: netip.PrefixFrom(homeIP, 32).String(), Mode: model.ModeOff},
					{CIDR: home.String(), Mode: model.ModeSplit},
					{CIDR: guest.String(), Mode: model.ModeSplit},
					{CIDR: "203.0.113.0/24", Mode: model.ModeOff},
				},
				Clients: []model.Client{{MAC: strings.ToUpper(mac), IP: tc.ip, Mode: tc.mode}},
			}
			cfg.Defaults()
			out, err := Compile(Input{Config: cfg, Neighbors: neighbors})
			require.NoError(t, err)
			if len(tc.exclude) == 0 {
				assert.Empty(t, out.Plan.Excluded)
			} else {
				assert.Equal(t, tc.exclude, out.Plan.Excluded)
			}
			if len(tc.scoped) == 0 {
				assert.Empty(t, out.Plan.ExcludedIngress)
			} else {
				assert.Equal(t, tc.scoped, out.Plan.ExcludedIngress)
			}
			assert.Equal(t, tc.sources, out.Plan.Sources)
			rules := string(out.RuleSets[classOff+".json"])
			for _, ip := range []netip.Addr{outsideIP, homeIP, guestIP, offIP, staticIP} {
				assert.Equal(t, slices.Contains(tc.exclude, ip), strings.Contains(rules, ip.String()+"/32"), "off rule-set has unexpected membership for %v: %s", ip, rules)
			}
		})
	}
}

func TestCompileAmbiguousOffKeepsOtherIngress(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.11 0x1 0x2 02:00:00:00:00:01 * br1
192.0.2.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	const shared = "192.0.2.10"
	cfg := &model.Config{
		LAN:       model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Intercept: model.Intercept{Mode: model.InterceptTProxy},
		Clients: []model.Client{
			{MAC: "02:00:00:00:00:01", Mode: model.ModeOff},
			{MAC: "02:00:00:00:00:02", Mode: model.ModeSplit, IP: shared},
		},
	}
	cfg.Defaults()
	neighbors := devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)
	out, err := Compile(Input{Config: cfg, Neighbors: neighbors})
	require.NoError(t, err)
	want := []netfilter.IngressSource{{IP: netip.MustParseAddr(shared), Interface: "br0"}}
	assert.Empty(t, out.Plan.Excluded)
	assert.Equal(t, want, out.Plan.ExcludedIngress)
	cidr := shared + "/32"
	assert.NotContains(t, string(out.RuleSets[classOff+".json"]), cidr, "scoped exclusion must not override the positive client class")
	assert.Contains(t, string(out.RuleSets[classSplit+".json"]), cidr, "scoped exclusion must not override the positive client class")
	rules := out.Plan.Render()
	for _, chain := range []string{netfilter.ChainTCP, netfilter.ChainUDP, netfilter.ChainQUIC} {
		prefix := "-A " + chain
		home := prefix + " -i br0 -s " + cidr
		guest := prefix + " -i br1 -s " + cidr
		bypass := strings.Index(rules, home+" -j RETURN")
		assert.GreaterOrEqual(t, bypass, 0, "%s: only br0 must bypass interception of %s:\n%s", chain, shared, rules)
		assert.Greater(t, strings.Index(rules, home+" -p "), bypass, "%s: only br0 must bypass interception of %s:\n%s", chain, shared, rules)
		assert.Contains(t, rules, guest+" -p ", "%s: only br0 must bypass interception of %s:\n%s", chain, shared, rules)
		assert.NotContains(t, rules, guest+" -j RETURN", "%s: only br0 must bypass interception of %s:\n%s", chain, shared, rules)
		assert.NotContains(t, rules, prefix+" -s "+cidr+" -j RETURN", "%s: only br0 must bypass interception of %s:\n%s", chain, shared, rules)
	}
	assert.NotContains(t, rules, "-A "+netfilter.ChainDNS+" -i br0 -s "+cidr, "scoped exclusion must not affect DNS interception")
}

// TestCompilePinnedOffExcludesActiveScopedSource guards the global scope of a
// pinned Off address: an active learned host at the same address must not keep
// interception on its ingress, even when no participating subnet covers it.
func TestCompilePinnedOffExcludesActiveScopedSource(t *testing.T) {
	const (
		offMAC   = "02:00:00:00:00:01"
		splitMAC = "02:00:00:00:00:02"
	)
	pinned := netip.MustParseAddr("192.0.2.10")
	subnet := netip.MustParsePrefix("192.0.2.0/24")
	for _, tc := range []struct {
		name     string
		networks []model.Network
		sources  []netip.Prefix
		ndms     bool
	}{
		{name: "scoped source without subnet"},
		{name: "NDMS Off without subnet", ndms: true},
		{
			name:     "scoped source with active subnet",
			networks: []model.Network{{CIDR: subnet.String(), Mode: model.ModeSplit}},
			sources:  []netip.Prefix{subnet},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &model.Config{
				LAN:      model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
				Networks: tc.networks,
				Clients: []model.Client{
					{MAC: offMAC, IP: pinned.String(), Mode: model.ModeOff},
					{MAC: splitMAC, Mode: model.ModeSplit},
				},
			}
			var members map[string]string
			if tc.ndms {
				cfg.Clients[0].Mode = model.ModeInherit
				members = map[string]string{offMAC: ""}
			}
			cfg.Defaults()
			neighbors := devices.Neighbors{Unique: map[string]devices.ARPBinding{
				splitMAC: {IP: pinned, Interface: "br0"},
			}}
			out, err := Compile(Input{Config: cfg, Neighbors: neighbors, NDMSMembers: members})
			require.NoError(t, err)
			assert.Equal(t, []netip.Addr{pinned}, out.Plan.Excluded, "want pinned Off address")
			assert.Empty(t, out.Plan.ExcludedIngress, "want global exclusion only")
			if len(tc.sources) == 0 {
				assert.Empty(t, out.Plan.Sources)
			} else {
				assert.Equal(t, tc.sources, out.Plan.Sources)
			}
			assert.Contains(t, string(out.RuleSets[classOff+".json"]), pinned.String()+"/32", "Off class lacks %s", pinned)
			rules := out.Plan.Render()
			assert.Contains(t, rules, "-s "+pinned.String()+"/32 -j RETURN", "firewall lacks global exclusion")
			assert.NotContains(t, rules, "-i br0 -s "+pinned.String()+"/32 -j RETURN", "scoped exclusion survived")
		})
	}
}

func TestCompileConflictingLearnedIPv4DoesNotCreatePositiveOverride(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	cfg := &model.Config{
		LAN:     model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Clients: []model.Client{{MAC: "02:00:00:00:00:01", Mode: model.ModeSplit}},
	}
	cfg.Defaults()
	neighbors := devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)
	out, err := Compile(Input{Config: cfg, Neighbors: neighbors})
	require.NoError(t, err)
	assert.Zero(t, out.Plan.SourceCount(), "conflicting address received a positive override: %+v", out.Plan)
	assert.NotContains(t, string(out.RuleSets[classSplit+".json"]), "192.0.2.10", "conflicting address received a positive override")
}

func TestCompileLearnedPositiveUsesObservedIngress(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br1
`
	const cidr = "192.0.2.10/32"
	ip := netip.MustParseAddr("192.0.2.10")
	cfg := &model.Config{
		LAN:       model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1", "wg-home"}},
		Intercept: model.Intercept{Mode: model.InterceptTProxy},
		Clients:   []model.Client{{MAC: "02:00:00:00:00:01", Mode: model.ModeSplit}},
	}
	cfg.Defaults()
	neighbors := devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)
	out, err := Compile(Input{Config: cfg, Neighbors: neighbors})
	require.NoError(t, err)
	want := []netfilter.IngressSource{{IP: ip, Interface: "br0"}, {IP: ip, Interface: "br1"}}
	assert.Empty(t, out.Plan.Sources)
	assert.Equal(t, want, out.Plan.SourcesIngress)
	assert.Contains(t, string(out.RuleSets[classSplit+".json"]), cidr, "scoped firewall sources lost the client policy in the engine")
	rules := out.Plan.Render()
	for _, chain := range []string{netfilter.ChainTCP, netfilter.ChainUDP, netfilter.ChainQUIC} {
		prefix := "-A " + chain + " -i "
		assert.Contains(t, rules, prefix+"br0 -s "+cidr+" ", "%s: learned IPv4 must intercept on br0", chain)
		assert.Contains(t, rules, prefix+"br1 -s "+cidr+" ", "%s: learned IPv4 must intercept on br1", chain)
		assert.NotContains(t, rules, prefix+"wg-home -s "+cidr+" ", "%s: learned IPv4 must not intercept on the ARP-less ingress", chain)
	}
}

func TestWireGuardFirewallBypassUsesOnlyIPv4(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint, host, bypass string
	}{
		{"ipv6", "[2001:db8::10]:42820", "2001:db8::10", ""},
		{"ipv4", "203.0.113.10:42820", "203.0.113.10", "203.0.113.10/32"},
		{"mapped", "[::ffff:203.0.113.10]:42820", "::ffff:203.0.113.10", "203.0.113.10/32"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yaml := strings.Replace(testYAML, "endpoint: 203.0.113.10:42820", `endpoint: "`+tc.endpoint+`"`, 1)
			cfg, err := model.Parse([]byte(yaml))
			require.NoError(t, err)
			out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
			require.NoError(t, err)
			assert.Equal(t, tc.host, out.ServerHosts["fi"])
			var sb struct {
				Endpoints []struct {
					Peers []struct {
						Address string `json:"address"`
					} `json:"peers"`
				} `json:"endpoints"`
			}
			require.NoError(t, json.Unmarshal(out.SingBox, &sb))
			if assert.Len(t, sb.Endpoints, 1) && assert.Len(t, sb.Endpoints[0].Peers, 1) {
				assert.Equal(t, tc.host, sb.Endpoints[0].Peers[0].Address)
			}
			for _, prefix := range out.Plan.Bypass {
				assert.True(t, prefix.Addr().Is4(), "non-IPv4 prefix in IPv4 firewall bypass: %s", prefix)
			}
			rules := out.Plan.Render()
			require.Contains(t, rules, "-A KEENPROXY_TCP -i br0 -s 192.168.7.0/24 -p tcp -j REDIRECT", "fixture must render interception for the IPv4 network")
			if tc.bypass != "" {
				assert.Contains(t, rules, "-A KEENPROXY_TCP -d "+tc.bypass+" -j RETURN\n", "IPv4 firewall missing peer bypass for %s", tc.bypass)
			}
		})
	}
}

func TestPlanFromModelDNSBypassSources(t *testing.T) {
	cfg, err := model.Parse([]byte("dns: {bypass_sources: [192.168.31.53, 192.168.31.54, 192.168.31.53]}"))
	require.NoError(t, err)
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.168.31.53"), netip.MustParseAddr("192.168.31.54")}, out.Plan.DNSBypassSources)
	assert.Zero(t, out.Plan.SourceCount(), "DNS bypass must not change participation or device exclusion")
	assert.Empty(t, out.Plan.Excluded, "DNS bypass must not change participation or device exclusion")
}

func joinField(v any) string {
	list, _ := v.([]any)
	var parts []string
	for _, x := range list {
		parts = append(parts, x.(string))
	}
	return strings.Join(parts, ",")
}

// Client address changes update rule-set files without changing sing-box configuration.
func TestAddressChangeKeepsConfig(t *testing.T) {
	a, b := compileWith(t, "192.168.7.104"), compileWith(t, "192.168.7.120")
	assert.Equal(t, string(a.SingBox), string(b.SingBox), "sing-box configuration must not depend on device address")
	name := FullClientRuleSetFilename("fi")
	full := string(b.RuleSets[name])
	assert.Contains(t, full, "192.168.7.120/32", "%s", name)
	assert.NotContains(t, full, "192.168.7.104", "%s", name)
	assert.Contains(t, string(b.RuleSets["clients-split.json"]), noSource, "empty class must contain a placeholder")
}

func TestCompilePipelineScopeGuard(t *testing.T) {
	cfg := scopeCompileConfig(t)
	cfg.Clients = []model.Client{{MAC: "02:00:00:00:00:01", IP: "192.0.2.12", Mode: model.ModeOff}}
	accepted := &netfilter.OpenWrtScopePlan{ExcludedSources: []netip.Prefix{netip.MustParsePrefix("192.0.2.14/32")}}
	for _, step := range []struct {
		name        string
		guard       ScopeGuard
		wantSource  string
		wantScoped  bool
		wantGuarded bool
	}{
		{"active", ScopeGuardNone, "192.0.2.12/32", true, false},
		{"keep TCP", ScopeGuardKeepTCP, "192.0.2.14/32", true, true},
		{"drop TCP", ScopeGuardDropTCP, "192.0.2.14/32", false, true},
	} {
		t.Run(step.name, func(t *testing.T) {
			out, err := Compile(Input{Config: cfg, AcceptedScope: accepted, ScopeGuard: step.guard})
			require.NoError(t, err)
			assert.Equal(t, step.wantGuarded, out.Plan.ScopeGuardOnly)
			if assert.NotNil(t, out.Plan.OpenWrtScope) {
				assert.Equal(t, []netip.Prefix{netip.MustParsePrefix(step.wantSource)}, out.Plan.OpenWrtScope.ExcludedSources)
			}
			assert.Equal(t, step.wantScoped, strings.Contains(string(out.SingBox), `"tag": "openwrt-scoped-tcp-in"`), "compiled core scoped inlet")
			assert.Contains(t, string(out.SingBox), `"tag": "tcp-in"`, "compiled core must keep the ordinary inlet")
		})
	}
}

func TestCompilePipelineArtifacts(t *testing.T) {
	cfg, err := model.Parse([]byte(`
lan: {interface: br-home}
dns: {listen: "0.0.0.0:15353", block_encrypted: true, bypass_sources: [192.0.2.9, 192.0.2.7, 192.0.2.9]}
intercept: {mode: tproxy, tcp_port: 15400, udp_port: 15401, fwmark: 42}
interception_bypass:
  - {name: Directory, enabled: true, sources: [192.0.2.12], destinations: [203.0.113.8], protocols: [tcp]}
connections:
  - {id: relay, type: singbox, fallback: direct, outbound: {type: http, server: 203.0.113.4, server_port: 1080}}
  - {id: member, subscription: feed, type: singbox, outbound: {type: socks, server: 203.0.113.5, server_port: 1080}}
subscriptions:
  - {id: feed, url: "https://provider.test/sub", mode: auto}
groups:
  - {name: Names, target: feed, fake_ip: true, entries: [z.test, a.test]}
networks:
  - {cidr: 192.0.2.0/24, mode: split}
clients:
  - {mac: "02:00:00:00:00:01", ip: 192.0.2.12, mode: full, target: relay}
  - {mac: "02:00:00:00:00:02", ip: 192.0.2.14, mode: split}
`))
	require.NoError(t, err)
	in := Input{Config: cfg, RuleSetDir: "fixture-sets", ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}}
	compile := func(in Input) Output {
		t.Helper()
		out, err := Compile(in)
		require.NoError(t, err, "expected an installable engine configuration")
		require.NotEmpty(t, out.SingBox, "expected an installable engine configuration")
		return out
	}

	watched := compile(in)
	p := watched.Plan
	assert.True(t, p.FakeIP)
	assert.True(t, p.BlockEncryptedDNS)
	assert.Equal(t, model.InterceptTProxy, p.Mode)
	assert.Equal(t, uint16(15353), p.DNSPort)
	assert.Equal(t, uint16(15400), p.TCPPort)
	assert.Equal(t, uint16(15401), p.UDPPort)
	assert.Equal(t, uint32(42), p.FWMark)
	assert.Equal(t, []string{"br-home"}, p.Interfaces)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, p.ProtectedPrefixes)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.7")}, p.DNSBypassSources)
	assert.Equal(t, []model.BypassMatch{{Protocol: "tcp", Source: netip.MustParsePrefix("192.0.2.12/32"), Destination: netip.MustParsePrefix("203.0.113.8/32")}}, p.InterceptionBypass)
	assert.Contains(t, p.Bypass, netip.MustParsePrefix("10.0.0.0/8"))
	assert.Contains(t, p.Bypass, netip.MustParsePrefix("203.0.113.4/32"))
	assert.NotContains(t, p.Bypass, netip.MustParsePrefix("203.0.113.5/32"))
	wantHosts := map[string]string{"relay": "203.0.113.4", "member": "203.0.113.5"}
	wantFailover := []FailoverChain{{ID: "relay", Tag: "failover-relay", Chain: []string{"relay", "direct"}}}
	wantSubscriptions := []SubscriptionChain{{ID: "feed", Tag: "subscription-feed", Mode: "auto", Members: []string{"member"}}}
	assert.Equal(t, wantHosts, watched.ServerHosts)
	assert.Equal(t, wantFailover, watched.Failover)
	assert.Equal(t, wantSubscriptions, watched.Subscriptions)
	assert.False(t, watched.InlineClientRules, "unbound configuration acquired inline routing metadata")
	assert.Nil(t, watched.BoundClientMembers, "unbound configuration acquired inline routing metadata")
	assert.Nil(t, watched.DirectClassBases, "unbound configuration acquired inline routing metadata")
	assert.Nil(t, watched.DirectSourceTags, "unbound configuration acquired inline routing metadata")
	assert.Nil(t, watched.DirectSelectorHeads, "unbound configuration acquired inline routing metadata")
	testPipelineRuleSets(t, watched, false)

	runtime := in
	runtime.IngressInterfaces = []string{}
	assert.Equal(t, []string{}, compile(runtime).Plan.Interfaces, "explicitly empty live ingress must not fall back to configured interfaces")
	runtimeCfg := *cfg
	runtime.Config = &runtimeCfg
	runtimeCfg.DNS.BypassSources = []string{"192.0.2.9"}
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.9")}, compile(runtime).Plan.DNSBypassSources, "one DNS exemption must be preserved")
	runtimeCfg.DNS.BypassSources = nil
	assert.Nil(t, compile(runtime).Plan.DNSBypassSources, "unset DNS exemptions must stay nil")
	runtimeCfg.DNS.BypassSources = []string{}
	assert.Nil(t, compile(runtime).Plan.DNSBypassSources, "explicitly empty DNS exemptions must compile to nil")

	cfg.Clients[0].DirectSourceIPv4 = "198.51.100.10"
	require.NoError(t, cfg.Validate())
	inline := compile(in)
	assert.True(t, inline.InlineClientRules)
	assert.Len(t, inline.Plan.Sources, 3)
	assert.Equal(t, watched.Plan, inline.Plan, "binding must switch client artifacts without changing firewall participation")
	testPipelineRuleSets(t, inline, true)
	wantBindingTag := "direct-source-198.51.100.10_"
	wantSelectorTag := "failover-relay/" + wantBindingTag
	assert.Equal(t, map[string]model.DirectSource{wantBindingTag: {IPv4: "198.51.100.10"}}, inline.DirectSourceTags)
	assert.Equal(t, map[string]string{wantSelectorTag: "relay"}, inline.DirectSelectorHeads)
	if assert.Len(t, inline.Failover, 1, "bound selector must participate in failover") {
		assert.Equal(t, []BoundDirectSelector{{Tag: wantSelectorTag, Direct: wantBindingTag}}, inline.Failover[0].BoundDirect)
	}
	var engine struct {
		Route struct {
			Rules []map[string]any
		}
	}
	require.NoError(t, json.Unmarshal(inline.SingBox, &engine))
	for tag, base := range inline.DirectClassBases {
		assert.Equal(t, "clients-full-relay", base, "bound class %q base", tag)
		assert.Equal(t, []string{"192.0.2.12/32"}, inline.BoundClientMembers[tag], "bound class %q members", tag)
		want := map[string]any{"rule_set": []any{tag}, "outbound": wantSelectorTag}
		assert.Contains(t, engine.Route.Rules, want, "bound Full class %q has no class-only route to %q", tag, wantSelectorTag)
	}
	require.Len(t, inline.DirectClassBases, 1, "expected one occupied bound class")
	require.Len(t, inline.BoundClientMembers, 1, "expected one occupied bound class")

	// Compare complete outputs across independent compilations, then mutate
	// the generated artifacts (not the runtime slices borrowed by the plan).
	other := compile(in)
	require.Equal(t, inline, other, "identical inputs produced different artifacts")
	generatedSnapshot := func(out Output) string {
		t.Helper()
		raw, err := json.Marshal([]any{
			out.SingBox, out.RuleSets, out.ServerHosts, out.BoundClientMembers,
			out.Failover, out.Subscriptions, out.Plan.Bypass,
		})
		require.NoError(t, err)
		return string(raw)
	}
	before := generatedSnapshot(other)
	for tag := range inline.BoundClientMembers {
		inline.BoundClientMembers[tag][0] = "192.0.2.99/32"
	}
	for name, raw := range inline.RuleSets {
		raw[0] = '!'
		delete(inline.RuleSets, name)
	}
	inline.SingBox[0] = '!'
	inline.ServerHosts["relay"] = "changed.test"
	inline.Failover[0].Chain[0] = "changed"
	inline.Subscriptions[0].Members[0] = "changed"
	inline.Plan.Bypass[0] = netip.Prefix{}
	assert.Equal(t, before, generatedSnapshot(other), "mutating one generation changed another generation's generated artifacts")
	recompiled := compile(in)
	assert.Equal(t, other, recompiled, "recompilation did not reproduce the original artifacts")
	assert.Equal(t, before, generatedSnapshot(recompiled), "recompilation did not reproduce the original artifacts")
	assert.Nil(t, cfg.Connections[0].Outbound["tag"], "compilation changed the configured outbound tag")
}

func testPipelineRuleSets(t *testing.T, out Output, inline bool) {
	t.Helper()
	var doc struct {
		DNS struct {
			Servers []struct {
				Names []string
			}
		}
		Route struct {
			RuleSets []struct {
				Tag, Type, Path string
				Rules           []struct {
					Sources []string `json:"source_ip_cidr"`
				}
			} `json:"rule_set"`
		}
	}
	require.NoError(t, json.Unmarshal(out.SingBox, &doc))
	if assert.Len(t, doc.DNS.Servers, 3, "engine did not publish sorted FakeIP names") {
		assert.Equal(t, []string{"a.test", "z.test"}, doc.DNS.Servers[2].Names, "engine did not publish sorted FakeIP names")
	}
	fallbackFound, splitFound := false, false
	for _, spec := range doc.Route.RuleSets {
		switch {
		case strings.HasPrefix(spec.Tag, "dns-"):
			fallbackFound = true
			assert.Equal(t, "local", spec.Type, "DNS fallback did not reference its generated nonmatching file: %+v", spec)
			assert.Equal(t, "fixture-sets/"+spec.Tag+".json", spec.Path, "DNS fallback did not reference its generated nonmatching file: %+v", spec)
			assert.Equal(t, `{"rules":[{"ip_cidr":["255.255.255.255/32"]}],"version":3}`, string(out.RuleSets[spec.Tag+".json"]))
		case spec.Tag == "clients-split":
			splitFound = true
			if inline {
				assert.Equal(t, "inline", spec.Type)
				assert.Empty(t, spec.Path)
				if assert.Len(t, spec.Rules, 1, "inline rule did not publish the split client's address: %+v", spec) {
					assert.Equal(t, []string{"192.0.2.14/32"}, spec.Rules[0].Sources)
				}
			} else {
				assert.Equal(t, "local", spec.Type, "watched split rule did not reference its local file: %+v", spec)
				assert.Equal(t, "fixture-sets/clients-split.json", spec.Path, "watched split rule did not reference its local file: %+v", spec)
			}
		}
	}
	wantCount := 5 // DNS fallback plus off/split/full-relay/full-feed class files
	if inline {
		wantCount = 1 // only the DNS fallback file may survive when classes are inline
	} else {
		for _, watched := range []struct{ file, source string }{
			{"clients-split.json", "192.0.2.14/32"},
			{"clients-off.json", "255.255.255.255/32"},
		} {
			var set struct {
				Rules []map[string][]string `json:"rules"`
			}
			if !assert.NoError(t, json.Unmarshal(out.RuleSets[watched.file], &set), "decode watched rule set %s", watched.file) {
				continue
			}
			want := []map[string][]string{{"source_ip_cidr": {watched.source}}}
			assert.Equal(t, want, set.Rules, "watched rule set %s", watched.file)
		}
	}
	assert.True(t, fallbackFound, "missing DNS fallback rule set")
	assert.True(t, splitFound, "missing clients-split rule set")
	assert.Len(t, out.RuleSets, wantCount)
}

func TestCompilePipelineFailurePriority(t *testing.T) {
	cfg := scopeCompileConfig(t)
	cfg.Groups[2].FakeIP = true
	cfg.Connections = append(cfg.Connections,
		model.Connection{ID: "pool-server", Type: model.ConnSingBox, Outbound: obj{"type": "http", "server": "198.18.25.4", "server_port": 1080}},
		model.Connection{ID: "broken", Type: model.ConnLink, Link: "vless://11111111-2222-3333-4444-555555555555@proxy.test:443?bad=%GG"},
	)
	cfg.InterceptionBypass = []model.InterceptionBypass{{
		Name: "Pool", Enabled: true, Sources: []string{"192.0.2.10"}, Destinations: []string{"198.18.50.0/24"}, Protocols: []string{"tcp"},
	}}
	in := Input{
		Config: cfg, IngressInterfaces: []string{"br0"},
		ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("198.18.75.0/24"), netip.MustParsePrefix("198.18.80.0/24")},
	}
	assertFailure := func(sentinel error, context string) error {
		t.Helper()
		out, err := Compile(in)
		require.Equal(t, Output{}, out)
		require.Error(t, err)
		if sentinel != nil {
			require.ErrorIs(t, err, sentinel)
		}
		require.ErrorContains(t, err, context)
		return err
	}
	assertFailure(ErrOpenWrtScopeTopology, "not an eligible")
	in.IngressInterfaces = []string{"br0", "br-work"}
	var rejected *LinkQueryError
	err := assertFailure(nil, "broken")
	require.ErrorAs(t, err, &rejected, "expected a typed connection rejection before bypass checks")
	require.Equal(t, "broken", rejected.Connection)
	cfg.Connections = cfg.Connections[:2]
	assertFailure(ErrFakeIPPoolConflict, "interception_bypass:")
	cfg.InterceptionBypass = nil
	assertFailure(ErrFakeIPPoolConflict, "198.18.25.4/32")
	cfg.Connections = cfg.Connections[:1]
	assertFailure(ErrFakeIPPoolConflict, "198.18.75.0/24")
	cfg.Groups[2].DisabledEntries = []string{"shared.example"}
	out, err := Compile(in)
	require.NoError(t, err, "inactive FakeIP must not reject protected destinations")
	require.False(t, out.Plan.FakeIP, "inactive FakeIP must not reject protected destinations")

	// A programmatic raw outbound can make encoding fail after the plan and
	// policy have been built. Neither artifact may escape that failure.
	cfg.Connections = append(cfg.Connections, model.Connection{
		ID: "unencodable", Type: model.ConnSingBox, Outbound: obj{"type": "direct", "bad": math.NaN()},
	})
	var unsupported *json.UnsupportedValueError
	err = assertFailure(nil, "NaN")
	require.ErrorAs(t, err, &unsupported, "expected a typed engine encoding failure")
}

func TestCompilePipelineIngressBudget(t *testing.T) {
	const offMAC = "02:00:00:00:00:01"
	cfg, err := model.Parse([]byte(`
lan: {interface: br-home, additional_interfaces: [br-guest]}
intercept: {mode: redirect}
networks:
  - {cidr: 198.18.0.0/15, mode: split}
clients:
  - {mac: "02:00:00:00:00:01", mode: "off"}
  - {mac: "02:00:00:00:00:02", ip: 192.0.2.12, mode: split}
`))
	require.NoError(t, err)
	// Four DNS rules, eight participant rules, two rules per learned Off
	// exception. The extra observed address (not configuration) tips the plan.
	atLimit := (model.MaxFirewallRules - 12) / 2
	bindings := make([]devices.ARPBinding, atLimit+1)
	for i := range bindings {
		bindings[i] = devices.ARPBinding{IP: netip.AddrFrom4([4]byte{198, 18, uint8(i >> 8), uint8(i)}), Interface: "br-home"}
	}
	in := Input{Config: cfg, Neighbors: devices.Neighbors{Multiple: map[string][]devices.ARPBinding{offMAC: bindings[:atLimit]}}}
	out, err := Compile(in)
	require.NoError(t, err, "budget equality must allow a complete plan")
	require.Len(t, out.Plan.ExcludedIngress, atLimit, "budget equality must allow a complete plan")
	require.NotEmpty(t, out.SingBox, "budget equality must allow a complete plan")
	in.Neighbors.Multiple[offMAC] = bindings
	out, err = Compile(in)
	var membership *IngressRuleBudgetMembership
	require.Equal(t, Output{}, out, "unbound over-budget plan leaked output")
	require.ErrorIs(t, err, ErrIngressRuleBudget)
	require.NotErrorAs(t, err, &membership, "unbound over-budget plan leaked membership")

	cfg.Clients[1].DirectSourceIPv4 = "192.0.2.80"
	// This makes encoding another possible failure; the rejected firewall
	// plan must still return only class membership, never an installable Output.
	cfg.Connections = []model.Connection{{ID: "unencodable", Type: model.ConnSingBox, Outbound: obj{"type": "direct", "bad": math.NaN()}}}
	out, err = Compile(in)
	require.Equal(t, Output{}, out, "bound over-budget plan must return only membership in the error")
	require.ErrorIs(t, err, ErrIngressRuleBudget)
	require.ErrorAs(t, err, &membership)
	require.Len(t, membership.Members, 1)
	for tag, sources := range membership.Members {
		assert.True(t, strings.HasPrefix(tag, "clients-source-"), "rejected plan reported wrong bound membership: %q = %v", tag, sources)
		assert.Equal(t, []string{"192.0.2.12/32"}, sources, "rejected plan reported wrong bound membership: %q", tag)
	}

	// If not even the classes can be built, there is no trustworthy bound
	// membership. This deliberately invalid caller input makes the invariant
	// fail before the bound budget error, but not before the unbound budget.
	cfg.Clients[1].Mode, cfg.Clients[1].Target = model.ModeFull, "missing"
	out, err = Compile(in)
	require.Equal(t, Output{}, out, "class failure lost priority for bound clients")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrIngressRuleBudget)
	require.ErrorContains(t, err, "missing compiled client routing class")
	cfg.Clients[1].DirectSourceIPv4 = ""
	out, err = Compile(in)
	require.Equal(t, Output{}, out, "unbound budget failure lost priority over class failure")
	require.ErrorIs(t, err, ErrIngressRuleBudget)
	require.NotErrorAs(t, err, &membership)
}

func TestSingBoxRenderingRegression(t *testing.T) {
	marshal := func(t *testing.T, v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	checkJSON := func(t *testing.T, name string, value any, literal string) {
		t.Helper()
		raw := marshal(t, value)
		assert.JSONEq(t, literal, string(raw), "%s", name)
	}
	boundNetwork := []policy{{
		source: netip.MustParsePrefix("192.0.2.0/24"), mode: model.ModeFull, target: model.TargetDirect,
		directSource: model.DirectSource{IPv4: "198.51.100.10"},
	}}

	t.Run("scoped fake IP blocks before ordinary and bound source rules", func(t *testing.T) {
		c := &model.Config{
			Intercept:    model.Intercept{Mode: model.InterceptTProxy, TCPPort: 15400, UDPPort: 15401},
			OpenWrtScope: &model.OpenWrtScope{Group: "Scoped"},
			Groups: []model.Group{
				{Name: "Blocked", Target: model.TargetBlock, Entries: []string{"ads.example"}},
				{Name: "Scoped", Target: "relay", Entries: []string{"scope.example", "203.0.113.0/24"}},
				{Name: "Database", Target: model.TargetDirect, Countries: []string{"US", "CA"}, Categories: []string{"CATALOG"}},
			},
		}
		scope := &compiledOpenWrtScope{
			target: "relay", domains: []string{"scope.example"},
			plan: netfilter.OpenWrtScopePlan{Ingress: "br-work", TCPPort: 10594, ReplyMark: 513,
				Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
		}
		conns := connOut{
			outbounds: []obj{{"type": "socks", "tag": "relay", "server": "198.51.100.42", "server_port": 1080}},
			endpoints: []obj{{"type": "tailscale", "tag": "other"}, {"type": "wireguard", "tag": "fixture-wg"}},
		}
		classes := []clientSourceClass{{tag: "clients-off", sources: []string{"192.0.2.12/32"}}}
		render := func() (obj, geoCodes) {
			return singBox(c, "fixture-sets", "fixture-sets", "fixture-native", boundNetwork, classes, []string{"192.0.2.13/32"},
				conns, nil, nil, newDirectRouting(c, nil, nil), scope, []string{"scope.example"}, true)
		}
		got, geo := render()
		checkJSON(t, "inbounds", got["inbounds"], `[
			{"type":"redirect","tag":"tcp-in","listen":"0.0.0.0","listen_port":15400},
			{"type":"tproxy","tag":"udp-in","listen":"0.0.0.0","listen_port":15401,"network":"udp","udp_mapping":"address_and_port_dependent"},
			{"type":"tproxy","tag":"openwrt-scoped-tcp-in","listen":"0.0.0.0","listen_port":10594,"network":"tcp","bind_interface":"br-work","routing_mark":513}
		]`)
		checkJSON(t, "route", got["route"], `{
			"final":"direct",
			"rules":[
				{"inbound":["tcp-in","udp-in","openwrt-scoped-tcp-in"],"domain_regex":".+","action":"resolve","server":"keenproxy-real","strategy":"ipv4_only","disable_cache":true},
				{"type":"logical","mode":"and","rules":[{"inbound":["tcp-in","udp-in","openwrt-scoped-tcp-in"]},{"domain_regex":".+","invert":true}],"action":"sniff"},
				{"type":"logical","mode":"and","rules":[{"inbound":["openwrt-scoped-tcp-in"]},{"rule_set":["group-0"]}],"action":"reject"},
				{"type":"logical","mode":"and","rules":[{"inbound":["openwrt-scoped-tcp-in"]},{"domain_suffix":["scope.example"]},{"ip_cidr":["203.0.113.0/24"]}],"outbound":"relay"},
				{"inbound":["openwrt-scoped-tcp-in"],"action":"reject"},
				{"ip_is_private":true,"outbound":"direct"},
				{"rule_set":["group-0"],"action":"reject"},
				{"source_ip_cidr":["192.0.2.13/32"],"action":"reject"},
				{"rule_set":["clients-off"],"outbound":"direct"},
				{"source_ip_cidr":["192.0.2.0/24"],"outbound":"direct-source-198.51.100.10_"}
			],
			"rule_set":[
				{"type":"inline","tag":"clients-off","rules":[{"source_ip_cidr":["192.0.2.12/32"]}]},
				{"type":"inline","tag":"group-0","rules":[{"domain_suffix":["ads.example"]}]},
				{"type":"local","format":"source","tag":"geoip-us","path":"fixture-sets/geoip-us.json"},
				{"type":"local","format":"source","tag":"geoip-ca","path":"fixture-sets/geoip-ca.json"},
				{"type":"local","format":"source","tag":"geocat-catalog","path":"fixture-sets/geocat-catalog.json"}
			]
		}`)
		checkJSON(t, "dns", got["dns"], `{"final":"keenproxy-local","servers":[
			{"type":"local","tag":"keenproxy-local"},
			{"type":"keenproxy-real-dns","tag":"keenproxy-real"},
			{"type":"keenproxy-fakeip","tag":"keenproxy-mapping","names":["scope.example"]}
		]}`)
		checkJSON(t, "endpoints", got["endpoints"], `[{"type":"tailscale","tag":"other"},{"type":"wireguard","tag":"fixture-wg"}]`)
		checkJSON(t, "outbounds", got["outbounds"], `[
			{"type":"direct","tag":"direct"},
			{"type":"socks","tag":"relay","server":"198.51.100.42","server_port":1080},
			{"type":"direct","tag":"direct-source-198.51.100.10_","inet4_bind_address":"198.51.100.10"}
		]`)
		checkJSON(t, "lx", got["lx"], `{"wg":{"buffers":{"read_datagram_count":32}}}`)
		assert.Equal(t, []string{"CA", "US"}, geo.countries, "database files requested: %+v", geo)
		assert.Equal(t, []string{"CATALOG"}, geo.categories, "database files requested: %+v", geo)
		again, _ := render()
		assert.Equal(t, marshal(t, got), marshal(t, again), "independent renders produced different byte sequences")
	})

	t.Run("ordinary UDP does not gain binding or endpoint options", func(t *testing.T) {
		c := &model.Config{Intercept: model.Intercept{Mode: model.InterceptTProxy, TCPPort: 15400, UDPPort: 15401}}
		got, _ := singBox(c, "", "", "", nil, nil, nil, connOut{}, nil, nil, newDirectRouting(c, nil, nil), nil, nil, false)
		checkJSON(t, "ordinary UDP configuration", got, `{
			"log":{"level":"warn","timestamp":true},
			"inbounds":[
				{"type":"redirect","tag":"tcp-in","listen":"0.0.0.0","listen_port":15400},
				{"type":"tproxy","tag":"udp-in","listen":"0.0.0.0","listen_port":15401,"network":"udp"}
			],
			"outbounds":[{"type":"direct","tag":"direct"}],
			"route":{"final":"direct","rules":[
				{"inbound":["tcp-in","udp-in"],"action":"sniff"},
				{"ip_is_private":true,"outbound":"direct"}
			]}
		}`)
	})

	t.Run("TCP binding does not gain UDP mapping or WireGuard tuning", func(t *testing.T) {
		c := &model.Config{Intercept: model.Intercept{Mode: model.InterceptRedirect, TCPPort: 15400, UDPPort: 15401}}
		classes := []clientSourceClass{{tag: "clients-off", filename: "clients-off.json"}}
		conns := connOut{endpoints: []obj{{"type": "tailscale", "tag": "other"}}}
		got, _ := singBox(c, "fixture-sets", "fixture-sets", "", boundNetwork, classes, nil, conns, nil, nil, newDirectRouting(c, nil, nil), nil, nil, false)
		checkJSON(t, "TCP-only configuration", got, `{
			"log":{"level":"warn","timestamp":true},
			"inbounds":[{"type":"redirect","tag":"tcp-in","listen":"0.0.0.0","listen_port":15400}],
			"endpoints":[{"type":"tailscale","tag":"other"}],
			"outbounds":[
				{"type":"direct","tag":"direct"},
				{"type":"direct","tag":"direct-source-198.51.100.10_","inet4_bind_address":"198.51.100.10"}
			],
			"route":{"final":"direct","rules":[
				{"inbound":["tcp-in"],"action":"sniff"},
				{"ip_is_private":true,"outbound":"direct"},
				{"rule_set":["clients-off"],"outbound":"direct"},
				{"source_ip_cidr":["192.0.2.0/24"],"outbound":"direct-source-198.51.100.10_"}
			],"rule_set":[{"type":"local","format":"source","tag":"clients-off","path":"fixture-sets/clients-off.json"}]}
		}`)
	})
}
