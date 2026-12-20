package compile

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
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
