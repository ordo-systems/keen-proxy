package compile

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPolicySourceFinalization(t *testing.T) {
	addr, prefix := netip.MustParseAddr, netip.MustParsePrefix
	binding := func(ip, iface string) devices.ARPBinding {
		return devices.ARPBinding{IP: addr(ip), Interface: iface}
	}
	check := func(t *testing.T, in Input, wantPlan netfilter.Plan, wantClients []policy) {
		t.Helper()
		// Editing one result must not affect later results from the same input.
		for i := range 2 {
			plan := netfilter.Plan{Interfaces: slices.Clone(wantPlan.Interfaces)}
			if wantPlan.OpenWrtScope != nil {
				plan.OpenWrtScope = &netfilter.OpenWrtScopePlan{Ingress: wantPlan.OpenWrtScope.Ingress}
			}
			clients, _ := policies(in, &plan, nil)
			assert.Equal(t, wantPlan, plan, "pass %d: firewall sources and exclusions", i+1)
			assert.Equal(t, wantClients, clients, "pass %d: engine clients", i+1)
			clear(plan.Sources)
			clear(plan.SourcesIngress)
			clear(plan.Excluded)
			clear(plan.ExcludedIngress)
			if plan.OpenWrtScope != nil {
				clear(plan.OpenWrtScope.ExcludedSources)
			}
			clear(clients)
		}
	}

	t.Run("ordered ordinary sources and exclusions", func(t *testing.T) {
		const learnedFirst, learnedMatch, learnedOff = "02:00:00:00:00:02", "02:00:00:00:00:05", "02:00:00:00:00:06"
		in := Input{
			Config: &model.Config{
				LAN: model.LAN{Interface: "br-lan", AdditionalInterfaces: []string{"br-guest"}},
				Networks: []model.Network{
					{CIDR: "203.0.113.44/32", Mode: model.ModeOff},
					{CIDR: "192.0.2.0/25", Mode: model.ModeFull, Target: "direct"},
					{CIDR: "203.0.113.0/24", Mode: model.ModeSplit},
				},
				Clients: []model.Client{
					{MAC: "02:00:00:00:00:01", IP: "198.51.100.77", Mode: model.ModeOff},
					{MAC: learnedFirst, Mode: model.ModeSplit},
					{MAC: "02:00:00:00:00:03", IP: "203.0.113.44", Mode: model.ModeOff},
					{MAC: "02:00:00:00:00:04", IP: "203.0.113.9", Mode: model.ModeSplit},
					{MAC: learnedMatch, Mode: model.ModeSplit},
					{MAC: learnedOff, Mode: model.ModeOff},
					{MAC: "02:00:00:00:00:07", IP: "198.51.100.99", Mode: model.ModeOff},
				},
			},
			Neighbors: devices.Neighbors{
				Unique: map[string]devices.ARPBinding{
					learnedFirst: binding("198.51.100.78", "br-lan"),
					learnedMatch: binding("198.51.100.77", "br-guest"),
				},
				Multiple: map[string][]devices.ARPBinding{
					learnedOff: {
						binding("203.0.113.70", "br-lan"),
						binding("198.51.100.79", "br-guest"),
						binding("203.0.113.60", "br-guest"),
					},
				},
			},
		}
		check(t, in, netfilter.Plan{
			Interfaces: []string{"br-lan", "br-guest"},
			Sources:    []netip.Prefix{prefix("203.0.113.9/32"), prefix("192.0.2.0/25"), prefix("203.0.113.0/24")},
			SourcesIngress: []netfilter.IngressSource{
				{IP: addr("198.51.100.78"), Interface: "br-lan"},
				{IP: addr("198.51.100.77"), Interface: "br-guest"},
			},
			Excluded: []netip.Addr{addr("198.51.100.77"), addr("203.0.113.44")},
			ExcludedIngress: []netfilter.IngressSource{
				{IP: addr("203.0.113.70"), Interface: "br-lan"},
				{IP: addr("203.0.113.60"), Interface: "br-guest"},
			},
		}, []policy{
			{source: prefix("198.51.100.78/32"), mode: model.ModeSplit},
			{source: prefix("203.0.113.9/32"), mode: model.ModeSplit},
			{source: prefix("198.51.100.77/32"), mode: model.ModeSplit},
			{source: prefix("198.51.100.77/32"), mode: model.ModeOff},
			{source: prefix("203.0.113.44/32"), mode: model.ModeOff},
		})
	})

	t.Run("scope retains unpinned alias filtered from ordinary plan", func(t *testing.T) {
		const learnedOff = "02:00:00:00:00:01"
		in := Input{
			Config: &model.Config{
				LAN: model.LAN{Interface: "br-lan"},
				Clients: []model.Client{
					{MAC: learnedOff, Mode: model.ModeOff},
					{MAC: "02:00:00:00:00:02", IP: "198.51.100.18", Mode: model.ModeSplit},
				},
			},
			Neighbors: devices.Neighbors{
				Unique: map[string]devices.ARPBinding{learnedOff: binding("198.51.100.10", "br-lan")},
				Aliases: map[string][]devices.ARPBinding{
					learnedOff: {binding("198.51.100.12", "br-lan"), binding("198.51.100.18", "br-lan")},
				},
			},
		}
		check(t, in, netfilter.Plan{
			Interfaces:      []string{"br-lan"},
			Sources:         []netip.Prefix{prefix("198.51.100.18/32")},
			ExcludedIngress: []netfilter.IngressSource{}, // populated, then filtered to empty
			OpenWrtScope: &netfilter.OpenWrtScopePlan{
				Ingress:         "br-lan",
				ExcludedSources: []netip.Prefix{prefix("198.51.100.10/32"), prefix("198.51.100.12/32")},
			},
		}, []policy{{source: prefix("198.51.100.18/32"), mode: model.ModeSplit}})
	})

	t.Run("unused outputs stay nil", func(t *testing.T) {
		check(t, Input{Config: &model.Config{}}, netfilter.Plan{Interfaces: []string{"br-lan"}}, nil)
	})
}

func TestClientClassPopulation(t *testing.T) {
	t.Run("inline_order_and_membership", func(t *testing.T) {
		const (
			profileV4   = "clients-source-a062435a4136020d7d235d24d1d41bc96e342165c09d1d2be3388f686e677353"
			profileDual = "clients-source-f0538a615b594e4c93b5a4c326c1672bca4523b3ae7bb0d540d8ecd116cefac9"
			splitV4     = "clients-source-557919b47192971ddf18ee0bc4e82eb3c21874bf2e7ba7a68ce8db3176bdd588"
		)
		profile := model.NDMSProfile{ID: "selected-groups"}
		v4 := model.DirectSource{IPv4: "192.0.2.1"}
		dual := model.DirectSource{IPv4: "192.0.2.1", IPv6: "2001:db8::1"}
		base := []clientSourceClass{
			{tag: "clients-off", filename: "clients-off.json"},
			{tag: "clients-split", filename: "clients-split.json"},
			{tag: "clients-profile-1", filename: "clients-profile-1.json", profile: profile},
		}
		clients := []policy{
			{source: netip.MustParsePrefix("198.51.100.40/32"), mode: model.ModeSplit, class: "clients-profile-1", directSource: dual},
			{source: netip.MustParsePrefix("198.51.100.30/32"), mode: model.ModeSplit, class: "clients-profile-1", directSource: v4},
			{source: netip.MustParsePrefix("198.51.100.20/32"), mode: model.ModeSplit, directSource: v4},
			{source: netip.MustParsePrefix("198.51.100.10/32"), mode: model.ModeSplit, class: "clients-profile-1", directSource: v4},
			{source: netip.MustParsePrefix("198.51.100.50/32"), mode: model.ModeSplit, class: "clients-profile-1"},
		}
		d := &directRouting{}
		got, gotBases, err := d.populateClientClasses(base, clients, true)
		want := []clientSourceClass{
			{tag: splitV4, base: "clients-split", directSource: v4, sources: []string{"198.51.100.20/32"}},
			{tag: "clients-profile-1", filename: "clients-profile-1.json", profile: profile, sources: []string{"198.51.100.50/32"}},
			{tag: profileV4, base: "clients-profile-1", profile: profile, directSource: v4, sources: []string{"198.51.100.10/32", "198.51.100.30/32"}},
			{tag: profileDual, base: "clients-profile-1", profile: profile, directSource: dual, sources: []string{"198.51.100.40/32"}},
		}
		wantBases := map[string]string{
			splitV4: "clients-split", profileV4: "clients-profile-1", profileDual: "clients-profile-1",
		}
		assert.NoError(t, err)
		assert.Equal(t, want, got)
		assert.Equal(t, wantBases, gotBases)
	})

	t.Run("watched_classes_own_their_output", func(t *testing.T) {
		base := []clientSourceClass{
			{tag: "clients-off", filename: "clients-off.json", sources: []string{"198.51.100.90/32", "198.51.100.80/32"}},
			{tag: "clients-split", filename: "clients-split.json"},
		}
		wantBase := []clientSourceClass{
			{tag: "clients-off", filename: "clients-off.json", sources: []string{"198.51.100.90/32", "198.51.100.80/32"}},
			{tag: "clients-split", filename: "clients-split.json"},
		}
		clients := []policy{
			{source: netip.MustParsePrefix("198.51.100.30/32"), mode: model.ModeOff},
			{source: netip.MustParsePrefix("198.51.100.10/32"), mode: model.ModeOff},
		}
		wantClients := append([]policy(nil), clients...)
		d := &directRouting{}
		got, bases, err := d.populateClientClasses(base, clients, false)
		want := []clientSourceClass{
			{tag: "clients-off", filename: "clients-off.json", sources: []string{"198.51.100.10/32", "198.51.100.30/32"}},
			{tag: "clients-split", filename: "clients-split.json"},
		}
		require.NoError(t, err)
		require.Equal(t, want, got)
		require.Nil(t, bases)
		got[0].sources[0] = "198.51.100.99/32"
		got[1].filename = "other.json"
		assert.Equal(t, wantBase, base, "caller inputs changed")
		assert.Equal(t, wantClients, clients, "caller inputs changed")
	})

	t.Run("missing_base_rejects_all_output", func(t *testing.T) {
		base := []clientSourceClass{{tag: "clients-off", filename: "clients-off.json"}}
		clients := []policy{
			{source: netip.MustParsePrefix("198.51.100.10/32"), mode: model.ModeOff},
			{source: netip.MustParsePrefix("198.51.100.20/32"), mode: model.ModeSplit, directSource: model.DirectSource{IPv4: "192.0.2.1"}},
		}
		d := &directRouting{}
		got, bases, err := d.populateClientClasses(base, clients, true)
		assert.Nil(t, got)
		assert.Nil(t, bases)
		assert.EqualError(t, err, "missing compiled client routing class")
	})
}

func TestBoundClientMembershipRejectsSingleConflict(t *testing.T) {
	const conflict = "198.51.100.11/32"
	sources := []string{conflict, "198.51.100.22/32"}
	classes := []clientSourceClass{{
		tag: "clients-source-one", base: "clients-split", sources: sources,
	}}
	d := &directRouting{}
	got := d.boundClientMembers(classes, nil, nil, []string{conflict})
	want := map[string][]string{"clients-source-one": {"198.51.100.22/32"}}
	require.Equal(t, want, got, "single-conflict quarantine membership")
	got["clients-source-one"][0] = "198.51.100.99/32"
	assert.Equal(t, []string{"198.51.100.11/32", "198.51.100.22/32"}, sources, "quarantine membership changed input")
}

func TestCompileClientPolicySources(t *testing.T) {
	binding := func(ip, iface string) devices.ARPBinding {
		return devices.ARPBinding{IP: netip.MustParseAddr(ip), Interface: iface}
	}
	compile := func(t *testing.T, in Input) Output {
		t.Helper()
		require.NoError(t, in.Config.Validate())
		out, err := Compile(in)
		require.NoError(t, err)
		return out
	}
	assertValues := func(t *testing.T, field string, got, want []string) {
		t.Helper()
		if len(want) == 0 {
			assert.Empty(t, got, field)
			return
		}
		assert.Equal(t, want, got, field)
	}
	prefixes := func(entries []netip.Prefix) []string {
		values := make([]string, 0, len(entries))
		for _, entry := range entries {
			values = append(values, entry.String())
		}
		return values
	}
	addresses := func(entries []netip.Addr) []string {
		values := make([]string, 0, len(entries))
		for _, entry := range entries {
			values = append(values, entry.String())
		}
		return values
	}
	ingress := func(entries []netfilter.IngressSource) []string {
		values := make([]string, 0, len(entries))
		for _, entry := range entries {
			values = append(values, entry.IP.String()+"@"+entry.Interface)
		}
		return values
	}
	assertMembers := func(t *testing.T, filename string, raw []byte, want ...string) {
		t.Helper()
		var set struct {
			Rules []struct {
				Sources []string `json:"source_ip_cidr"`
			} `json:"rules"`
		}
		require.NoError(t, json.Unmarshal(raw, &set), "%s: expected one source rule, got %s", filename, raw)
		require.Len(t, set.Rules, 1, "%s: expected one source rule, got %s", filename, raw)
		assertValues(t, filename, set.Rules[0].Sources, want)
	}

	t.Run("single LAN retains primary and filters aliases", func(t *testing.T) {
		const offMAC = "02:00:00:00:00:0a"
		cfg := &model.Config{
			LAN:      model.LAN{Interface: "br0"},
			Networks: []model.Network{{CIDR: "192.0.2.0/24", Mode: model.ModeSplit}},
			Clients: []model.Client{
				{MAC: "02-00-00-00-00-0A", Mode: model.ModeOff},
				{MAC: "02:00:00:00:00:01", IP: "192.0.2.19", Mode: model.ModeSplit},
				{MAC: "02:00:00:00:00:02", IP: "192.0.2.18", Mode: model.ModeSplit},
				{MAC: "02:00:00:00:00:03", Mode: model.ModeSplit},
			},
		}
		cfg.Defaults()
		out := compile(t, Input{Config: cfg, Neighbors: devices.Neighbors{
			Unique: map[string]devices.ARPBinding{
				offMAC:              binding("192.0.2.20", "br0"),
				"02:00:00:00:00:03": binding("192.0.2.30", "br0"),
				"02:00:00:00:00:04": binding("192.0.2.16", "br0"),
				"02:00:00:00:00:05": binding("192.0.2.30", "br0"),
			},
			Aliases: map[string][]devices.ARPBinding{
				offMAC: {
					binding("192.0.2.11", "br0"), binding("192.0.2.14", "br0"),
					binding("192.0.2.16", "br0"), binding("192.0.2.17", "br-guest"),
					binding("192.0.2.18", "br0"), binding("192.0.2.19", "br0"),
				},
			},
		}})
		assertValues(t, "global sources", prefixes(out.Plan.Sources), []string{
			"192.0.2.19/32", "192.0.2.18/32", "192.0.2.30/32", "192.0.2.0/24",
		})
		assertValues(t, "ingress sources", ingress(out.Plan.SourcesIngress), nil)
		assertValues(t, "global exclusions", addresses(out.Plan.Excluded), []string{"192.0.2.20"})
		assertValues(t, "ingress exclusions", ingress(out.Plan.ExcludedIngress), []string{"192.0.2.11@br0", "192.0.2.14@br0"})
		assertMembers(t, "clients-off.json", out.RuleSets["clients-off.json"], "192.0.2.20/32")
	})

	t.Run("multi LAN separates scope conflicts and ordered outputs", func(t *testing.T) {
		const multiMAC, offMAC = "02:00:00:00:00:01", "02:00:00:00:00:02"
		cfg := scopeCompileConfig(t)
		cfg.LAN.AdditionalInterfaces = append(cfg.LAN.AdditionalInterfaces, "br-guest")
		cfg.Networks = []model.Network{
			{CIDR: "198.51.100.90/32", Mode: model.ModeOff},
			{CIDR: "198.51.100.80/32", Mode: model.ModeOff},
			{CIDR: "198.51.100.0/24", Mode: model.ModeSplit},
		}
		cfg.Clients = []model.Client{
			{MAC: "02:00:00:00:00:03", IP: "198.51.100.50", Mode: model.ModeSplit},
			{MAC: multiMAC, Mode: model.ModeSplit},
			{MAC: "02:00:00:00:00:04", Mode: model.ModeSplit},
			{MAC: "02:00:00:00:00:05", Mode: model.ModeSplit},
			{MAC: offMAC, Mode: model.ModeOff},
			{MAC: "02:00:00:00:00:06", IP: "198.51.100.40", Mode: model.ModeOff},
			{MAC: "02:00:00:00:00:07", Mode: model.ModeFull, Target: "direct"},
			{MAC: "02:00:00:00:00:08", Mode: model.ModeSplit},
			{MAC: "02:00:00:00:00:09", Mode: model.ModeSplit},
		}
		in := Input{Config: cfg, IngressInterfaces: []string{"br0", "br-work"}, Neighbors: devices.Neighbors{
			Unique: map[string]devices.ARPBinding{
				multiMAC:            binding("198.51.100.90", "br0"),
				"02:00:00:00:00:03": binding("198.51.100.51", "br-work"),
				"02:00:00:00:00:04": binding("198.51.100.80", "br0"),
				"02:00:00:00:00:05": binding("198.51.100.70", "br-guest"),
				"02:00:00:00:00:06": binding("198.51.100.41", "br-work"),
				"02:00:00:00:00:07": binding("198.51.100.30", "br-work"),
				"02:00:00:00:00:08": binding("198.51.100.20", "br0"),
				"02:00:00:00:00:0a": binding("198.51.100.20", "br-work"),
			},
			Multiple: map[string][]devices.ARPBinding{
				multiMAC: {binding("198.51.100.90", "br0"), binding("198.51.100.90", "br-work")},
				offMAC: {
					binding("198.51.100.60", "br0"), binding("198.51.100.61", "br-work"),
					binding("198.51.100.62", "br-guest"),
				},
			},
		}}
		check := func(out Output) {
			require.NotNil(t, out.Plan.OpenWrtScope, "configured OpenWrt scope missing")
			assertValues(t, "global sources", prefixes(out.Plan.Sources), []string{"198.51.100.50/32", "198.51.100.0/24"})
			assertValues(t, "ingress sources", ingress(out.Plan.SourcesIngress), []string{
				"198.51.100.90@br0", "198.51.100.90@br-work", "198.51.100.80@br0", "198.51.100.30@br-work",
			})
			assertValues(t, "global exclusions", addresses(out.Plan.Excluded), []string{"198.51.100.40"})
			assertValues(t, "ingress exclusions", ingress(out.Plan.ExcludedIngress), []string{"198.51.100.60@br0", "198.51.100.61@br-work"})
			assertValues(t, "scope exclusions", prefixes(out.Plan.OpenWrtScope.ExcludedSources), []string{
				"198.51.100.30/32", "198.51.100.40/32", "198.51.100.61/32", "198.51.100.80/32",
			})
			assertMembers(t, "clients-split.json", out.RuleSets["clients-split.json"],
				"198.51.100.50/32", "198.51.100.70/32", "198.51.100.80/32", "198.51.100.90/32")
			// Full Direct shares the engine's system Direct class with Off, but still intercepts.
			assertMembers(t, "clients-off.json", out.RuleSets["clients-off.json"], "198.51.100.30/32", "198.51.100.40/32")
		}
		out := compile(t, in)
		check(out)
		clear(out.Plan.Sources)
		clear(out.Plan.SourcesIngress)
		clear(out.Plan.Excluded)
		clear(out.Plan.ExcludedIngress)
		clear(out.Plan.OpenWrtScope.ExcludedSources)
		check(compile(t, in))
	})
}

func TestPolicyCompilationUsesFirstNetworkForSystemOverride(t *testing.T) {
	cfg, err := model.Parse([]byte(`
networks:
  - {cidr: 192.0.2.39/25, mode: split}
  - {cidr: 192.0.2.0/24, mode: split, direct_source_ipv6: "2001:db8::90"}
  - {cidr: 203.0.113.0/24, mode: split, direct_source_ipv4: 198.51.100.90}
clients:
  - {mac: "02:00:00:00:00:01", ip: 192.0.2.12, direct_source_ipv6: system}
  - {mac: "02:00:00:00:00:02", ip: 192.0.2.200, direct_source_ipv6: system}
  - {mac: "02:00:00:00:00:03", ip: 198.51.100.10}
  - {mac: "02:00:00:00:00:04", ip: 203.0.113.20, direct_source_ipv4: system}
`))
	require.NoError(t, err)
	out, err := Compile(Input{Config: cfg})
	require.NoError(t, err)
	wantMembers := map[string][]string{"clients-split": {"192.0.2.200/32", "203.0.113.20/32"}}
	assert.Equal(t, wantMembers, out.BoundClientMembers, "bound client members")
	wantSources := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.12/32"), netip.MustParsePrefix("192.0.2.200/32"), netip.MustParsePrefix("203.0.113.20/32"),
		netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	}
	assert.Equal(t, wantSources, out.Plan.Sources, "ordinary sources")
	assert.NotContains(t, string(out.SingBox), "198.51.100.10/32", "client without a matching network must not acquire an inherited policy")
}

func TestPolicyCompilationSeparatesScopedAndOrdinarySources(t *testing.T) {
	const splitMAC, offMAC = "02:00:00:00:00:01", "02:00:00:00:00:02"
	cfg := scopeCompileConfig(t)
	cfg.Networks = append(cfg.Networks, model.Network{CIDR: "192.168.8.12/32", Mode: model.ModeOff})
	cfg.Clients = []model.Client{{MAC: splitMAC, Mode: model.ModeSplit}, {MAC: offMAC, Mode: model.ModeOff}}
	require.NoError(t, cfg.Validate())
	splitIP := netip.MustParseAddr("192.168.8.12")
	for _, tt := range []struct {
		name, splitIngress   string
		learnOff             bool
		wantScopedExclusion  []netip.Prefix
		wantIngressExclusion []netfilter.IngressSource
	}{
		{name: "unresolved", wantScopedExclusion: []netip.Prefix{netip.MustParsePrefix("192.168.8.12/32")}},
		{name: "split on scoped ingress", splitIngress: "br-work"},
		{
			name: "split on another ingress", splitIngress: "br0",
			wantScopedExclusion: []netip.Prefix{netip.MustParsePrefix("192.168.8.12/32")},
		},
		{
			name: "off on scope only", splitIngress: "br0", learnOff: true,
			wantScopedExclusion:  []netip.Prefix{netip.MustParsePrefix("192.168.8.12/32"), netip.MustParsePrefix("192.168.8.14/32")},
			wantIngressExclusion: []netfilter.IngressSource{},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			unique := map[string]devices.ARPBinding{}
			var wantIngressSources []netfilter.IngressSource
			if tt.splitIngress != "" {
				unique[splitMAC] = devices.ARPBinding{IP: splitIP, Interface: tt.splitIngress}
				wantIngressSources = []netfilter.IngressSource{{IP: splitIP, Interface: tt.splitIngress}}
			}
			if tt.learnOff {
				unique[offMAC] = devices.ARPBinding{IP: netip.MustParseAddr("192.168.8.14"), Interface: "br-work"}
			}
			out, err := Compile(Input{Config: cfg, Neighbors: devices.Neighbors{Unique: unique}})
			require.NoError(t, err)
			assert.Equal(t, tt.wantScopedExclusion, out.Plan.OpenWrtScope.ExcludedSources, "scoped exclusions")
			assert.Equal(t, wantIngressSources, out.Plan.SourcesIngress, "ordinary ingress sources")
			assert.Equal(t, tt.wantIngressExclusion, out.Plan.ExcludedIngress, "ordinary ingress exclusions")
			assert.Nil(t, out.Plan.Excluded, "unexpected global exclusions")
		})
	}
}

func TestConnectionOutboundOrder(t *testing.T) {
	direct := obj{"tag": "direct", "type": "direct"}
	block := obj{"tag": "block", "type": "block"}
	ready := obj{"tag": "ready", "type": "socks"}
	paused := obj{"tag": "paused-member", "type": "selector", "outbounds": []string{"block"}}
	disabled := obj{"tag": "disabled", "type": "selector", "outbounds": []string{"block"}}
	failover := obj{
		"tag": "failover-ready", "type": "selector", "outbounds": []string{"ready", "direct"},
		"default": "ready", "interrupt_exist_connections": true,
	}
	stoppedFailover := obj{
		"tag": "failover-stopped", "type": "selector", "outbounds": []string{"block"},
		"default": "block", "interrupt_exist_connections": true,
	}
	feed := obj{
		"tag": "subscription-active", "type": "selector", "outbounds": []string{"ready", "backup"},
		"default": "ready", "interrupt_exist_connections": false,
	}
	stoppedFeed := obj{
		"tag": "subscription-paused", "type": "selector", "outbounds": []string{"block"},
		"default": "block", "interrupt_exist_connections": false,
	}
	for _, tt := range []struct {
		name        string
		stalePin    bool
		detourBlock bool
		stopChain   bool
		stopFeed    bool
		want        []obj
	}{
		{"working_pin", false, false, false, false, []obj{direct, ready, paused, disabled, failover, feed}},
		{"missing_pin", true, false, true, true, []obj{direct, ready, paused, disabled, block, failover, stoppedFailover, feed, stoppedFeed}},
		{"fallback_first_needs_block", false, false, true, true, []obj{direct, ready, paused, disabled, failover, block, stoppedFailover, feed, stoppedFeed}},
		{"subscription_first_needs_block", false, false, false, true, []obj{direct, ready, paused, disabled, failover, feed, block, stoppedFeed}},
		{"detour_already_declared_block", true, true, true, true, []obj{direct, ready, block, paused, disabled, failover, stoppedFailover, feed, stoppedFeed}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{
				Connections: []model.Connection{
					{ID: "ready", Subscription: "active"}, {ID: "paused-member", Subscription: "paused"}, {ID: "disabled", Disabled: true},
				},
				Subscriptions: []model.Subscription{{ID: "active"}, {ID: "paused", Disabled: true}},
				OpenWrtScope:  &model.OpenWrtScope{Group: "scoped"},
				Groups: []model.Group{
					{Name: "global", Target: "block"},
					{Name: "scoped", Target: "active", SubscriptionMember: "gone"},
					{Name: "disabled", Target: "active", SubscriptionMember: "gone", Disabled: true},
					{Name: "pin", Target: "active", SubscriptionMember: "ready"},
				},
			}
			if tt.stalePin {
				cfg.Groups[3].SubscriptionMember = "gone"
			}
			tags := map[string]string{"paused-member": "block", "disabled": "block"}
			// Leave spare capacity to catch writes into the caller's backing array.
			raw := make([]obj, 4)
			raw[0] = obj{"tag": "ready", "type": "socks"}
			n := 1
			if tt.detourBlock {
				raw[1] = obj{"tag": "block", "type": "block"}
				n++
			}
			chains := []FailoverChain{{Tag: "failover-ready", Chain: []string{"ready", "direct"}}}
			if tt.stopChain {
				chains = append(chains, FailoverChain{Tag: "failover-stopped", Chain: []string{"block"}})
			}
			feeds := []SubscriptionChain{{Tag: "subscription-active", Members: []string{"ready", "backup"}}}
			if tt.stopFeed {
				feeds = append(feeds, SubscriptionChain{Tag: "subscription-paused", Members: []string{"block"}})
			}
			got := connectionOutbounds(cfg, connOut{outbounds: raw[:n], blockedDetour: tt.detourBlock}, chains, feeds, tags)
			require.Equal(t, tt.want, got, "outbounds")
			for i, out := range raw[:n] {
				assert.Equal(t, tt.want[i+1], out, "compiled input %d changed", i)
			}
			for _, spare := range raw[n:] {
				assert.Nil(t, spare, "wrote through outbound input's spare capacity: %#v", raw)
			}
		})
	}
}

func TestBoundClientMembershipProjection(t *testing.T) {
	t.Run("quarantine_removes_conflicts", func(t *testing.T) {
		network := netip.MustParsePrefix("198.51.100.0/24")
		d := newDirectRouting(&model.Config{}, nil, nil)
		networks := []policy{
			{source: network, mode: model.ModeFull, target: "exit", directSource: model.DirectSource{IPv4: "192.0.2.1"}},
			{source: network, mode: model.ModeSplit, directSource: model.DirectSource{IPv4: "192.0.2.2"}},
		}
		clients := []policy{
			{source: netip.MustParsePrefix("198.51.100.20/32"), mode: model.ModeSplit, class: "clients-profile-4", systemOverrideNetwork: 2},
			{source: netip.MustParsePrefix("198.51.100.10/32"), mode: model.ModeSplit, class: "clients-profile-4", systemOverrideNetwork: 2},
			{source: netip.MustParsePrefix("198.51.100.11/32"), mode: model.ModeSplit, class: "clients-profile-4", systemOverrideNetwork: 2},
			{source: netip.MustParsePrefix("198.51.100.30/32"), mode: model.ModeSplit, systemOverrideNetwork: 1},
			{source: netip.MustParsePrefix("198.51.100.40/32"), mode: model.ModeSplit},
		}
		bound := []string{"198.51.100.11/32", "198.51.100.21/32", "198.51.100.22/32"}
		classes := []clientSourceClass{
			{tag: "clients-split", sources: []string{"198.51.100.30/32", "198.51.100.40/32"}},
			{tag: "clients-source-kept", base: "clients-split", sources: bound},
			{tag: "clients-source-dropped", base: "clients-split", sources: []string{"198.51.100.11/32", "198.51.100.22/32"}},
		}
		got := d.boundClientMembers(classes, clients, networks, []string{"198.51.100.11/32", "198.51.100.22/32"})
		want := map[string][]string{
			"clients-profile-4":   {"198.51.100.10/32", "198.51.100.20/32"},
			"clients-source-kept": {"198.51.100.21/32"},
		}
		require.Equal(t, want, got, "quarantine membership")
		got["clients-source-kept"][0] = "198.51.100.99/32"
		assert.Equal(t, []string{"198.51.100.11/32", "198.51.100.21/32", "198.51.100.22/32"}, bound, "quarantine changed input class")
	})
	t.Run("no_conflicts", func(t *testing.T) {
		d := newDirectRouting(&model.Config{}, nil, nil)
		classes := []clientSourceClass{
			{tag: "clients-source-kept", base: "clients-split", sources: []string{"198.51.100.10/32", "198.51.100.20/32"}},
			{tag: "clients-source-empty", base: "clients-split"},
		}
		want := map[string][]string{"clients-source-kept": {"198.51.100.10/32", "198.51.100.20/32"}}
		assert.Equal(t, want, d.boundClientMembers(classes, nil, nil, nil), "uncontested membership")
		assert.Nil(t, d.boundClientMembers(classes[1:], nil, nil, nil), "empty quarantine membership")
	})
}

func TestSourceRuleOrderAndMatching(t *testing.T) {
	t.Run("adjacent_policy_runs", func(t *testing.T) {
		d := newDirectRouting(&model.Config{}, nil, map[string]string{"exit": "failover-exit"})
		bound := model.DirectSource{IPv4: "192.0.2.1"}
		policies := []policy{
			{source: netip.MustParsePrefix("198.51.100.20/32"), mode: model.ModeFull, target: "exit", directSource: bound},
			{source: netip.MustParsePrefix("198.51.100.10/32"), mode: model.ModeFull, target: "exit"},
			{source: netip.MustParsePrefix("198.51.100.0/24"), mode: model.ModeOff, directSource: bound},
			{source: netip.MustParsePrefix("203.0.113.0/24"), mode: model.ModeFull, target: "exit"},
			{source: netip.MustParsePrefix("192.0.2.0/25"), mode: model.ModeFull, target: "direct", directSource: bound},
			{source: netip.MustParsePrefix("192.0.2.0/24"), mode: model.ModeFull, target: "direct"},
		}
		want := []obj{
			{"source_ip_cidr": []string{"198.51.100.10/32", "198.51.100.20/32"}, "outbound": "failover-exit"},
			{"source_ip_cidr": []string{"198.51.100.0/24"}, "outbound": "direct"},
			{"source_ip_cidr": []string{"203.0.113.0/24"}, "outbound": "failover-exit"},
			{"source_ip_cidr": []string{"192.0.2.0/25"}, "outbound": "direct-source-192.0.2.1_"},
			{"source_ip_cidr": []string{"192.0.2.0/24"}, "outbound": "direct"},
		}
		assert.Equal(t, want, d.sourceRules(policies, nil), "ordered source rules")
	})
	t.Run("split_destination_tiers", func(t *testing.T) {
		d := newDirectRouting(&model.Config{}, nil, map[string]string{"exit": "failover-exit"})
		policies := []policy{{
			source: netip.MustParsePrefix("198.51.100.0/24"), mode: model.ModeSplit,
			directSource: model.DirectSource{IPv4: "192.0.2.2"},
		}}
		groups := []groupSet{
			{tags: []string{"explicit"}, target: "exit"},
			{tags: []string{"dns-answer"}, target: "exit", dns: true},
			{tags: []string{"native"}, target: "exit", native: true},
			{tags: []string{"geoip-ca", "geoip-us"}, target: "direct", invert: true},
		}
		src := []string{"198.51.100.0/24"}
		matchSrc := obj{"source_ip_cidr": src}
		want := []obj{
			{"source_ip_cidr": src, "rule_set": []string{"explicit"}, "outbound": "failover-exit"},
			{"type": "logical", "mode": "and", "rules": []obj{matchSrc, {
				"type": "logical", "mode": "and", "rules": []obj{
					{"rule_set": []string{"dns-answer"}}, {"domain_regex": []string{".+"}, "invert": true},
				},
			}}, "outbound": "failover-exit"},
			{"type": "logical", "mode": "and", "rules": []obj{matchSrc, {"rule_set": []string{"native"}}}, "outbound": "failover-exit"},
			{"type": "logical", "mode": "and", "rules": []obj{matchSrc, {"rule_set": []string{"geoip-ca", "geoip-us"}, "invert": true}}, "outbound": "direct-source-192.0.2.2_"},
			{"source_ip_cidr": src, "outbound": "direct-source-192.0.2.2_"},
		}
		assert.Equal(t, want, d.sourceRules(policies, groups), "ordered split rules")
	})
}

type routedClient struct {
	client model.Client
	class  string
}

func TestRoutingClientsWithoutOverlay(t *testing.T) {
	first := model.Client{MAC: "02:00:00:00:00:02", Name: "Identity", IP: "192.0.2.2"}
	second := model.Client{MAC: "02:00:00:00:00:01", Mode: model.ModeSplit}
	in := Input{Config: &model.Config{Clients: []model.Client{first, second}}}

	var got []routedClient
	for cl, class := range routingClients(in, map[string]string{"all": "clients-split"}) {
		got = append(got, routedClient{cl, class})
	}
	assertRoutedClients(t, got, []routedClient{{first, ""}, {second, ""}})
}

func TestRoutingClientsOverlayPrecedence(t *testing.T) {
	const (
		manualMode   = "02:bb:00:00:00:09"
		manualTarget = "02:bb:00:00:00:08"
		identity     = "02:bb:00:00:00:07"
		offline      = "02:bb:00:00:00:06"
		unknown      = "02:bb:00:00:00:05"
		unassigned   = "02:bb:00:00:00:04"
		uniqueOff    = "02:bb:00:00:00:03"
		multiSplit   = "02:bb:00:00:00:02"
		uniqueSplit  = "02:bb:00:00:00:01"
		emptyMulti   = "02:bb:00:00:00:10"
		offlineOnly  = "02:bb:00:00:00:11"
		unmanaged    = "02:bb:00:00:00:12"
	)
	mode := model.Client{MAC: "02-BB-00-00-00-09", Mode: model.ModeOff}
	target := model.Client{MAC: manualTarget, Target: "vpn"}
	pinned := model.Client{MAC: "02:BB:00:00:00:07", Name: "Pinned", IP: "192.0.2.7", DirectSourceIPv4: "system"}
	noNeighbor := model.Client{MAC: offline, Name: "Offline"}
	noMember := model.Client{MAC: unknown, Name: "Unmanaged"}
	noClass := model.Client{MAC: unassigned}
	ipOnly := model.Client{IP: "192.0.2.20"}
	persisted := []model.Client{mode, target, pinned, noNeighbor, noMember, noClass, ipOnly}
	clients := slices.Clone(persisted)
	one := devices.ARPBinding{IP: netip.MustParseAddr("192.0.2.30"), Interface: "br0"}
	two := devices.ARPBinding{IP: netip.MustParseAddr("192.0.2.31"), Interface: "br1"}
	in := Input{
		Config: &model.Config{Clients: clients},
		NDMSMembers: map[string]string{
			manualMode: "media", manualTarget: "all", identity: "media", offline: "",
			unassigned: "inactive", uniqueOff: "", multiSplit: "media", uniqueSplit: "all",
			emptyMulti: "all", offlineOnly: "all", "": "media",
		},
		Neighbors: devices.Neighbors{
			Unique: map[string]devices.ARPBinding{
				manualMode: one, identity: one, uniqueOff: one, uniqueSplit: one, unmanaged: one,
			},
			Multiple: map[string][]devices.ARPBinding{
				manualTarget: {one, two}, multiSplit: {one, two}, uniqueSplit: {one, two},
				emptyMulti: nil, unmanaged: {one, two},
			},
		},
	}
	seq := routingClients(in, map[string]string{"media": "clients-profile-1", "all": "clients-split"})
	want := []routedClient{
		{mode, ""},
		{target, ""},
		{model.Client{MAC: "02:BB:00:00:00:07", Name: "Pinned", IP: "192.0.2.7", Mode: model.ModeSplit, DirectSourceIPv4: "system"}, "clients-profile-1"},
		{model.Client{MAC: offline, Name: "Offline", Mode: model.ModeOff}, ""},
		{noMember, ""},
		{model.Client{MAC: unassigned, Mode: model.ModeOff}, ""},
		{ipOnly, ""},
		{model.Client{MAC: uniqueSplit, Mode: model.ModeSplit}, "clients-split"},
		{model.Client{MAC: multiSplit, Mode: model.ModeSplit}, "clients-profile-1"},
		{model.Client{MAC: uniqueOff, Mode: model.ModeOff}, ""},
	}
	for range 2 {
		var got []routedClient
		for cl, class := range seq {
			got = append(got, routedClient{cl, class})
		}
		assertRoutedClients(t, got, want)
		require.Equal(t, persisted, clients, "routing clients changed persisted rows")
	}
}

func TestRoutingClientsWithOneOverlayMember(t *testing.T) {
	const off = "02:00:00:00:00:01"
	in := Input{
		Config:      &model.Config{},
		NDMSMembers: map[string]string{off: "inactive"},
		Neighbors: devices.Neighbors{Multiple: map[string][]devices.ARPBinding{
			off: {{IP: netip.MustParseAddr("192.0.2.1"), Interface: "br0"}},
		}},
	}
	for _, tt := range []struct {
		name    string
		clients []model.Client
		want    model.Client
	}{
		{"overlay only", nil, model.Client{MAC: off, Mode: model.ModeOff}},
		{"single persisted identity", []model.Client{{MAC: off, Name: "Device"}}, model.Client{MAC: off, Name: "Device", Mode: model.ModeOff}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in.Config.Clients = tt.clients
			var got []routedClient
			for cl, class := range routingClients(in, nil) {
				got = append(got, routedClient{cl, class})
			}
			assertRoutedClients(t, got, []routedClient{{tt.want, ""}})
		})
	}
}

func TestRoutingClientsStopsWhenYieldDeclines(t *testing.T) {
	first := routedClient{client: model.Client{MAC: "02:00:00:00:00:02", Mode: model.ModeFull, Target: "vpn"}}
	second := routedClient{client: model.Client{MAC: "02:00:00:00:00:01", Mode: model.ModeOff}}
	const firstOverlay, nextOverlay = "02:00:00:00:00:03", "02:00:00:00:00:04"
	overlay := routedClient{model.Client{MAC: firstOverlay, Mode: model.ModeSplit}, "clients-split"}
	in := Input{
		Config: &model.Config{Clients: []model.Client{first.client, second.client}},
		Neighbors: devices.Neighbors{Unique: map[string]devices.ARPBinding{
			firstOverlay: {IP: netip.MustParseAddr("192.0.2.3")},
			nextOverlay:  {IP: netip.MustParseAddr("192.0.2.4")},
		}},
	}
	members := map[string]string{firstOverlay: "all", nextOverlay: "all"}
	for _, tt := range []struct {
		name    string
		members map[string]string
		want    []routedClient
	}{
		{"legacy", nil, []routedClient{first}},
		{"persisted with overlay", members, []routedClient{first}},
		{"first synthesized", members, []routedClient{first, second, overlay}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in.NDMSMembers = tt.members
			var got []routedClient
			routingClients(in, map[string]string{"all": "clients-split"})(func(cl model.Client, class string) bool {
				got = append(got, routedClient{cl, class})
				return len(got) < len(tt.want)
			})
			assertRoutedClients(t, got, tt.want)
		})
	}
}

func assertRoutedClients(t *testing.T, got, want []routedClient) {
	t.Helper()
	if len(want) == 0 {
		assert.Empty(t, got, "routing clients")
		return
	}
	assert.Equal(t, want, got, "routing clients")
}
