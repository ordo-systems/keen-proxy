package compile

import (
	"encoding/json"
	"math"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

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
