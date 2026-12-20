package compile

import (
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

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
			if err != nil {
				t.Fatal(err)
			}
			if out.Plan.ScopeGuardOnly != step.wantGuarded || out.Plan.OpenWrtScope == nil ||
				!reflect.DeepEqual(out.Plan.OpenWrtScope.ExcludedSources, []netip.Prefix{netip.MustParsePrefix(step.wantSource)}) {
				t.Errorf("guard or scope exclusions differ from the expected snapshot: %+v", out.Plan)
			}
			if strings.Contains(string(out.SingBox), `"tag": "openwrt-scoped-tcp-in"`) != step.wantScoped ||
				!strings.Contains(string(out.SingBox), `"tag": "tcp-in"`) {
				t.Errorf("compiled core must keep the ordinary inlet and scoped inlet=%t", step.wantScoped)
			}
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
	if err != nil {
		t.Fatal(err)
	}
	in := Input{Config: cfg, RuleSetDir: "fixture-sets", ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}}
	compile := func(in Input) Output {
		t.Helper()
		out, err := Compile(in)
		if err != nil || len(out.SingBox) == 0 {
			t.Fatalf("expected an installable engine configuration, got err=%v and %d engine bytes", err, len(out.SingBox))
		}
		return out
	}

	watched := compile(in)
	p := watched.Plan
	if !p.FakeIP || !p.BlockEncryptedDNS || p.Mode != model.InterceptTProxy || p.DNSPort != 15353 ||
		p.TCPPort != 15400 || p.UDPPort != 15401 || p.FWMark != 42 ||
		!slices.Equal(p.Interfaces, []string{"br-home"}) ||
		!slices.Equal(p.ProtectedPrefixes, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}) {
		t.Errorf("unexpected preflight firewall plan: %+v", p)
	}
	if want := []netip.Addr{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.7")}; !reflect.DeepEqual(p.DNSBypassSources, want) {
		t.Errorf("DNS exemptions = %v, want %v", p.DNSBypassSources, want)
	}
	if want := []model.BypassMatch{{Protocol: "tcp", Source: netip.MustParsePrefix("192.0.2.12/32"), Destination: netip.MustParsePrefix("203.0.113.8/32")}}; !reflect.DeepEqual(p.InterceptionBypass, want) {
		t.Errorf("interception exemptions = %v, want %v", p.InterceptionBypass, want)
	}
	if !slices.Contains(p.Bypass, netip.MustParsePrefix("10.0.0.0/8")) ||
		!slices.Contains(p.Bypass, netip.MustParsePrefix("203.0.113.4/32")) ||
		slices.Contains(p.Bypass, netip.MustParsePrefix("203.0.113.5/32")) {
		t.Errorf("expected a private bypass and only the standalone server exemption: %v", p.Bypass)
	}
	wantHosts := map[string]string{"relay": "203.0.113.4", "member": "203.0.113.5"}
	wantFailover := []FailoverChain{{ID: "relay", Tag: "failover-relay", Chain: []string{"relay", "direct"}}}
	wantSubscriptions := []SubscriptionChain{{ID: "feed", Tag: "subscription-feed", Mode: "auto", Members: []string{"member"}}}
	if !reflect.DeepEqual(watched.ServerHosts, wantHosts) || !reflect.DeepEqual(watched.Failover, wantFailover) || !reflect.DeepEqual(watched.Subscriptions, wantSubscriptions) {
		t.Errorf("unexpected transport metadata: hosts=%v failover=%+v subscriptions=%+v", watched.ServerHosts, watched.Failover, watched.Subscriptions)
	}
	if watched.InlineClientRules || watched.BoundClientMembers != nil || watched.DirectClassBases != nil ||
		watched.DirectSourceTags != nil || watched.DirectSelectorHeads != nil {
		t.Errorf("unbound configuration acquired inline routing metadata")
	}
	testPipelineRuleSets(t, watched, false)

	runtime := in
	runtime.IngressInterfaces = []string{}
	if got := compile(runtime).Plan.Interfaces; got == nil || len(got) != 0 {
		t.Errorf("explicitly empty live ingress must not fall back to configured interfaces: %#v", got)
	}
	runtimeCfg := *cfg
	runtime.Config = &runtimeCfg
	runtimeCfg.DNS.BypassSources = []string{"192.0.2.9"}
	if got := compile(runtime).Plan.DNSBypassSources; !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr("192.0.2.9")}) {
		t.Errorf("one DNS exemption must be preserved: %#v", got)
	}
	runtimeCfg.DNS.BypassSources = nil
	if got := compile(runtime).Plan.DNSBypassSources; got != nil {
		t.Errorf("unset DNS exemptions must stay nil: %#v", got)
	}
	runtimeCfg.DNS.BypassSources = []string{}
	if got := compile(runtime).Plan.DNSBypassSources; got != nil {
		t.Errorf("explicitly empty DNS exemptions must compile to nil: %#v", got)
	}

	cfg.Clients[0].DirectSourceIPv4 = "198.51.100.10"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	inline := compile(in)
	if !inline.InlineClientRules || len(inline.Plan.Sources) != 3 || !reflect.DeepEqual(inline.Plan, watched.Plan) {
		t.Errorf("binding must switch client artifacts without changing firewall participation: %+v", inline.Plan)
	}
	testPipelineRuleSets(t, inline, true)
	wantBindingTag := "direct-source-198.51.100.10_"
	wantSelectorTag := "failover-relay/" + wantBindingTag
	if want := (map[string]model.DirectSource{wantBindingTag: {IPv4: "198.51.100.10"}}); !reflect.DeepEqual(inline.DirectSourceTags, want) {
		t.Errorf("source bindings = %v, want %v", inline.DirectSourceTags, want)
	}
	if want := (map[string]string{wantSelectorTag: "relay"}); !reflect.DeepEqual(inline.DirectSelectorHeads, want) {
		t.Errorf("selector heads = %v, want %v", inline.DirectSelectorHeads, want)
	}
	if want := ([]BoundDirectSelector{{Tag: wantSelectorTag, Direct: wantBindingTag}}); len(inline.Failover) != 1 || !reflect.DeepEqual(inline.Failover[0].BoundDirect, want) {
		t.Errorf("bound selector must participate in failover: %+v", inline.Failover)
	}
	var engine struct {
		Route struct {
			Rules []map[string]any
		}
	}
	if err := json.Unmarshal(inline.SingBox, &engine); err != nil {
		t.Fatal(err)
	}
	for tag, base := range inline.DirectClassBases {
		if base != "clients-full-relay" || !reflect.DeepEqual(inline.BoundClientMembers[tag], []string{"192.0.2.12/32"}) {
			t.Errorf("bound class %q base=%q, members=%v", tag, base, inline.BoundClientMembers[tag])
		}
		want := map[string]any{"rule_set": []any{tag}, "outbound": wantSelectorTag}
		if !slices.ContainsFunc(engine.Route.Rules, func(rule map[string]any) bool { return reflect.DeepEqual(rule, want) }) {
			t.Errorf("bound Full class %q has no class-only route to %q", tag, wantSelectorTag)
		}
	}
	if len(inline.DirectClassBases) != 1 || len(inline.BoundClientMembers) != 1 {
		t.Fatalf("expected one occupied bound class: %v / %v", inline.DirectClassBases, inline.BoundClientMembers)
	}

	// Compare complete outputs across independent compilations, then mutate
	// the generated artifacts (not the runtime slices borrowed by the plan).
	other := compile(in)
	if !reflect.DeepEqual(inline, other) {
		t.Fatal("identical inputs produced different artifacts")
	}
	generatedSnapshot := func(out Output) string {
		t.Helper()
		raw, err := json.Marshal([]any{
			out.SingBox, out.RuleSets, out.ServerHosts, out.BoundClientMembers,
			out.Failover, out.Subscriptions, out.Plan.Bypass,
		})
		if err != nil {
			t.Fatal(err)
		}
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
	if generatedSnapshot(other) != before {
		t.Error("mutating one generation changed another generation's generated artifacts")
	}
	recompiled := compile(in)
	if !reflect.DeepEqual(other, recompiled) || generatedSnapshot(recompiled) != before {
		t.Error("recompilation did not reproduce the original artifacts")
	}
	if cfg.Connections[0].Outbound["tag"] != nil {
		t.Error("compilation changed the configured outbound tag")
	}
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
	if err := json.Unmarshal(out.SingBox, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.DNS.Servers) != 3 || !reflect.DeepEqual(doc.DNS.Servers[2].Names, []string{"a.test", "z.test"}) {
		t.Errorf("engine did not publish sorted FakeIP names: %+v", doc.DNS)
	}
	fallbackFound, splitFound := false, false
	for _, spec := range doc.Route.RuleSets {
		switch {
		case strings.HasPrefix(spec.Tag, "dns-"):
			fallbackFound = true
			if spec.Type != "local" || spec.Path != "fixture-sets/"+spec.Tag+".json" ||
				string(out.RuleSets[spec.Tag+".json"]) != `{"rules":[{"ip_cidr":["255.255.255.255/32"]}],"version":3}` {
				t.Errorf("DNS fallback did not reference its generated nonmatching file: %+v, %s", spec, out.RuleSets[spec.Tag+".json"])
			}
		case spec.Tag == "clients-split":
			splitFound = true
			if inline {
				if spec.Type != "inline" || spec.Path != "" || len(spec.Rules) != 1 ||
					!reflect.DeepEqual(spec.Rules[0].Sources, []string{"192.0.2.14/32"}) {
					t.Errorf("inline rule did not publish the split client's address: %+v", spec)
				}
			} else if spec.Type != "local" || spec.Path != "fixture-sets/clients-split.json" {
				t.Errorf("watched split rule did not reference its local file: %+v", spec)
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
			if err := json.Unmarshal(out.RuleSets[watched.file], &set); err != nil {
				t.Errorf("decode watched rule set %s: %v", watched.file, err)
				continue
			}
			want := []map[string][]string{{"source_ip_cidr": {watched.source}}}
			if !reflect.DeepEqual(set.Rules, want) {
				t.Errorf("watched rule set %s has rules %v, want exactly %v", watched.file, set.Rules, want)
			}
		}
	}
	if !fallbackFound || !splitFound || len(out.RuleSets) != wantCount {
		t.Errorf("incomplete or unexpected rule sets, fallback=%t split=%t files=%d, want %d", fallbackFound, splitFound, len(out.RuleSets), wantCount)
	}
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
		if !reflect.DeepEqual(out, Output{}) || err == nil ||
			(sentinel != nil && !errors.Is(err, sentinel)) || !strings.Contains(err.Error(), context) {
			t.Fatalf("Compile = %+v, %v; want empty output and %q (%v)", out, err, context, sentinel)
		}
		return err
	}
	assertFailure(ErrOpenWrtScopeTopology, "not an eligible")
	in.IngressInterfaces = []string{"br0", "br-work"}
	var rejected *LinkQueryError
	if err := assertFailure(nil, "broken"); !errors.As(err, &rejected) || rejected.Connection != "broken" {
		t.Fatalf("expected a typed connection rejection before bypass checks, got %v", err)
	}
	cfg.Connections = cfg.Connections[:2]
	assertFailure(ErrFakeIPPoolConflict, "interception_bypass:")
	cfg.InterceptionBypass = nil
	assertFailure(ErrFakeIPPoolConflict, "198.18.25.4/32")
	cfg.Connections = cfg.Connections[:1]
	assertFailure(ErrFakeIPPoolConflict, "198.18.75.0/24")
	cfg.Groups[2].DisabledEntries = []string{"shared.example"}
	if out, err := Compile(in); err != nil || out.Plan.FakeIP {
		t.Fatalf("inactive FakeIP must not reject protected destinations: FakeIP=%t, err=%v", out.Plan.FakeIP, err)
	}

	// A programmatic raw outbound can make encoding fail after the plan and
	// policy have been built. Neither artifact may escape that failure.
	cfg.Connections = append(cfg.Connections, model.Connection{
		ID: "unencodable", Type: model.ConnSingBox, Outbound: obj{"type": "direct", "bad": math.NaN()},
	})
	var unsupported *json.UnsupportedValueError
	if err := assertFailure(nil, "NaN"); !errors.As(err, &unsupported) {
		t.Fatalf("expected a typed engine encoding failure, got %v", err)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	// Four DNS rules, eight participant rules, two rules per learned Off
	// exception. The extra observed address (not configuration) tips the plan.
	atLimit := (model.MaxFirewallRules - 12) / 2
	bindings := make([]devices.ARPBinding, atLimit+1)
	for i := range bindings {
		bindings[i] = devices.ARPBinding{IP: netip.AddrFrom4([4]byte{198, 18, uint8(i >> 8), uint8(i)}), Interface: "br-home"}
	}
	in := Input{Config: cfg, Neighbors: devices.Neighbors{Multiple: map[string][]devices.ARPBinding{offMAC: bindings[:atLimit]}}}
	out, err := Compile(in)
	if err != nil || len(out.Plan.ExcludedIngress) != atLimit || len(out.SingBox) == 0 {
		t.Fatalf("budget equality must allow a complete plan: exclusions=%d, err=%v", len(out.Plan.ExcludedIngress), err)
	}
	in.Neighbors.Multiple[offMAC] = bindings
	out, err = Compile(in)
	var membership *IngressRuleBudgetMembership
	if !reflect.DeepEqual(out, Output{}) || !errors.Is(err, ErrIngressRuleBudget) || errors.As(err, &membership) {
		t.Fatalf("unbound over-budget plan leaked output or membership: error=%v, outputs empty=%t", err, reflect.DeepEqual(out, Output{}))
	}

	cfg.Clients[1].DirectSourceIPv4 = "192.0.2.80"
	// This makes encoding another possible failure; the rejected firewall
	// plan must still return only class membership, never an installable Output.
	cfg.Connections = []model.Connection{{ID: "unencodable", Type: model.ConnSingBox, Outbound: obj{"type": "direct", "bad": math.NaN()}}}
	out, err = Compile(in)
	if !reflect.DeepEqual(out, Output{}) || !errors.Is(err, ErrIngressRuleBudget) || !errors.As(err, &membership) ||
		len(membership.Members) != 1 {
		t.Fatalf("bound over-budget plan must return only membership in the error: error=%v, membership=%+v, outputs empty=%t", err, membership, reflect.DeepEqual(out, Output{}))
	}
	for tag, sources := range membership.Members {
		if !strings.HasPrefix(tag, "clients-source-") || !reflect.DeepEqual(sources, []string{"192.0.2.12/32"}) {
			t.Errorf("rejected plan reported wrong bound membership: %q = %v", tag, sources)
		}
	}

	// If not even the classes can be built, there is no trustworthy bound
	// membership. This deliberately invalid caller input makes the invariant
	// fail before the bound budget error, but not before the unbound budget.
	cfg.Clients[1].Mode, cfg.Clients[1].Target = model.ModeFull, "missing"
	out, err = Compile(in)
	if !reflect.DeepEqual(out, Output{}) || err == nil || errors.Is(err, ErrIngressRuleBudget) ||
		!strings.Contains(err.Error(), "missing compiled client routing class") {
		t.Fatalf("class failure lost priority for bound clients: error=%v, outputs empty=%t", err, reflect.DeepEqual(out, Output{}))
	}
	cfg.Clients[1].DirectSourceIPv4 = ""
	out, err = Compile(in)
	if !reflect.DeepEqual(out, Output{}) || !errors.Is(err, ErrIngressRuleBudget) || errors.As(err, &membership) {
		t.Fatalf("unbound budget failure lost priority over class failure: error=%v, outputs empty=%t", err, reflect.DeepEqual(out, Output{}))
	}
}
