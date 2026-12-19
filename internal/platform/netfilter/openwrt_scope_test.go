package netfilter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func testScopePlan() Plan {
	return Plan{
		Mode: model.InterceptTProxy, Interfaces: []string{"family", "work"}, DNSPort: 15353,
		FWMark: 0x100, DNSBypassSources: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		OpenWrtScope: &OpenWrtScopePlan{
			Ingress: "work", DNSListen: netip.MustParseAddrPort("192.0.2.5:15354"), TCPPort: 18082, ReplyMark: 0x2000c,
			Destinations:    []netip.Prefix{netip.MustParsePrefix("10.77.0.80/32")},
			ExcludedSources: []netip.Prefix{netip.MustParsePrefix("192.0.2.11/32")},
		},
	}
}

type scopeTestRunner struct {
	calls, batches []string
	dump           []byte
	err            error
}

func (r *scopeTestRunner) Run(_ context.Context, stdin, name string, args ...string) error {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if stdin != "" {
		r.batches = append(r.batches, stdin)
	}
	return r.err
}

func (r *scopeTestRunner) Capture(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return r.dump, r.err
}

func TestOpenWrtScopeTransactions(t *testing.T) {
	r := &scopeTestRunner{}
	f := &Firewall{Run: r}
	for _, op := range []func(context.Context, Plan) error{f.InstallOpenWrtScope, f.VerifyOpenWrtScope, f.GuardOpenWrtScope} {
		if err := op(t.Context(), Plan{}); err != nil {
			t.Fatal(err)
		}
	}
	if len(r.calls) != 0 {
		t.Fatalf("unscoped plan invoked nft: %v", r.calls)
	}
	p := testScopePlan()
	for _, op := range []func() error{
		func() error { return f.InstallOpenWrtScope(t.Context(), p) },
		func() error { return f.InstallOpenWrtScope(t.Context(), p) },
		func() error { return f.GuardOpenWrtScope(t.Context(), p) },
		func() error { return f.RemoveOpenWrtScope(t.Context()) },
		func() error { return f.RemoveOpenWrtScope(t.Context()) },
	} {
		if err := op(); err != nil {
			t.Fatal(err)
		}
	}
	wantCalls := []string{"nft -f -", "nft -f -", "nft -f -", "nft -f -", "nft -f -"}
	if !slices.Equal(r.calls, wantCalls) || len(r.batches) != len(wantCalls) {
		t.Fatalf("each operation must apply exactly one batch: %v", r.calls)
	}
	const remove = "add table ip keenproxy_scope\ndelete table ip keenproxy_scope\n"
	const replace = remove + "table ip keenproxy_scope {\n"
	if r.batches[3] != remove || r.batches[4] != remove || !strings.HasPrefix(r.batches[0], replace) ||
		r.batches[0] != r.batches[1] || !strings.HasPrefix(r.batches[2], replace) {
		t.Fatalf("replacement or removal did not target the dedicated table idempotently: %v", r.batches)
	}
	const dns = `iifname "work" ip saddr != { 192.0.2.10 } meta l4proto { tcp, udp } th dport 53`
	const app = `iifname "work" ip saddr != { 192.0.2.11/32 } ip daddr { 10.77.0.80/32 } tcp dport != 53 fib daddr type unicast`
	full := r.batches[0]
	for _, want := range []string{
		"hook prerouting priority -300; policy accept;", dns + " ct zone set 12", app + " ct zone set 12",
		"hook output priority -300; policy accept;", "meta mark 0x2000c ip saddr 192.0.2.5 meta l4proto { tcp, udp } th sport 15354 ct zone set 12",
		"meta mark 0x2000c ip saddr { 10.77.0.80/32 } tcp sport != 53 ct zone set 12",
		app + " ct zone 12 ct direction original tproxy to 127.0.0.1:18082 meta mark set meta mark | 0x100 accept",
		"type nat hook prerouting priority -105; policy accept;", dns + " ct zone 12 dnat to 192.0.2.5:15354",
		"ct zone 12 ct direction original ct status dnat ip daddr 192.0.2.5 meta l4proto { tcp, udp } th dport 15354 ct original proto-dst 53 return",
		"ip daddr 192.0.2.5 meta l4proto { tcp, udp } th dport 15354 drop", `iifname "work" fib daddr type local tcp dport 18082 drop`,
		"hook forward priority -5; policy accept;", "ct original ip daddr { 10.77.0.80/32 } ct original proto-dst != 53 drop",
	} {
		if !strings.Contains(full, want) {
			t.Errorf("missing scoped rule: %s\n%s", want, full)
		}
	}
	guard := r.batches[2]
	for _, want := range []string{dns + " drop", app + " drop", "th dport 15354 drop", `iifname "work" fib daddr type local tcp dport 18082 drop`} {
		if !strings.Contains(guard, want) {
			t.Errorf("missing fallback rule: %s\n%s", want, guard)
		}
	}
	for _, unwanted := range []string{"tproxy", "dnat", "ct zone", "hook output"} {
		if strings.Contains(guard, unwanted) {
			t.Errorf("guard still intercepts with %q:\n%s", unwanted, guard)
		}
	}
}

func TestOpenWrtScopeRejectsUnsafePlan(t *testing.T) {
	for _, mutate := range []func(*Plan){
		func(p *Plan) { p.OpenWrtScope.ReplyMark = 0x20000 },
		func(p *Plan) { p.OpenWrtScope.DNSListen = netip.MustParseAddrPort("192.0.2.5:53") },
		func(p *Plan) { p.OpenWrtScope.TCPPort = 53 },
		func(p *Plan) { p.OpenWrtScope.Destinations = []netip.Prefix{netip.MustParsePrefix("172.0.0.0/8")} },
	} {
		p := testScopePlan()
		mutate(&p)
		r := &scopeTestRunner{}
		f := &Firewall{Run: r}
		for _, apply := range []func(context.Context, Plan) error{f.InstallOpenWrtScope, f.GuardOpenWrtScope} {
			if err := apply(t.Context(), p); err == nil || len(r.calls) != 0 {
				t.Errorf("unsafe plan did not fail before applying: err=%v, calls=%v", err, r.calls)
			}
		}
	}
}

func TestOpenWrtScopeGuardAllowsProtectedOverlap(t *testing.T) {
	p := testScopePlan()
	p.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}
	r := &scopeTestRunner{}
	f := &Firewall{Run: r}
	if err := f.InstallOpenWrtScope(t.Context(), p); err == nil || !strings.Contains(err.Error(), "overlaps protected prefix") || len(r.calls) != 0 {
		t.Fatalf("active scope accepted overlapping prefix: err=%v, calls=%v", err, r.calls)
	}
	if err := f.GuardOpenWrtScope(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	const drop = `iifname "work" ip saddr != { 192.0.2.11/32 } ip daddr { 10.77.0.80/32 } tcp dport != 53 fib daddr type unicast drop`
	if len(r.batches) != 1 || !strings.Contains(r.batches[0], drop) {
		t.Fatalf("guard did not keep fencing the overlapping destination: %v", r.batches)
	}
}

func TestVerifyOpenWrtScope(t *testing.T) {
	p := testScopePlan()
	chains, err := scopeChains(p, false)
	if err != nil {
		t.Fatal(err)
	}
	type object = map[string]any
	var good []object
	good = append(good, object{"metainfo": object{"json_schema_version": 1}}, object{"table": object{"family": "ip", "name": scopeTable}})
	for _, c := range chains {
		good = append(good, object{"chain": object{"family": "ip", "table": scopeTable, "name": c.name,
			"hook": c.hook, "type": c.kind, "prio": c.priority, "policy": "accept"}})
		for _, rule := range c.rules {
			good = append(good, object{"rule": object{"family": "ip", "table": scopeTable, "chain": c.name,
				"comment": scopeRuleID(rule), "expr": []object{{"match": object{}}}}})
		}
	}
	nftErr := errors.New("fw4 unavailable")
	for _, tt := range []struct {
		name string
		dump []object
		err  error
	}{
		{name: "full", dump: good},
		{name: "missing table", dump: good[:1]},
		{name: "missing chain", dump: slices.Delete(slices.Clone(good), 2, 3)},
		{name: "missing rule", dump: slices.Clone(good[:len(good)-1])},
		{name: "out of order", dump: slices.Replace(slices.Clone(good), 3, 5, good[4], good[3])},
		{name: "fw4 failure", dump: good, err: nftErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := json.Marshal(object{"nftables": tt.dump})
			if err != nil {
				t.Fatal(err)
			}
			r := &scopeTestRunner{dump: raw, err: tt.err}
			f := &Firewall{Run: r}
			err = f.VerifyOpenWrtScope(t.Context(), p)
			if (err == nil) != (tt.name == "full") || (tt.err != nil && !errors.Is(err, tt.err)) {
				t.Fatalf("verification: %v", err)
			}
			want := []string{"nft list table inet fw4"}
			if tt.err == nil {
				want = append(want, "nft -j list table ip keenproxy_scope")
			}
			if !slices.Equal(r.calls, want) || len(r.batches) != 0 {
				t.Fatalf("unexpected verification commands: %v", r.calls)
			}
		})
	}
}

func TestOpenWrtScopeLegacyFallback(t *testing.T) {
	p := testScopePlan()
	p.Bypass = DefaultBypass()
	p.BlockEncryptedDNS = true
	p.TCPPort = 18081
	p.Sources = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	raw := p.Render()
	for _, proto := range []string{"tcp", "udp"} {
		if strings.Contains(raw, "-A "+ChainDNS+" -i work ") ||
			!strings.Contains(raw, "-A "+ChainDNS+" -i family -p "+proto+" -m "+proto+" --dport 53 -j REDIRECT") {
			t.Fatalf("legacy DNS redirect did not exclude just scoped ingress:\n%s", raw)
		}
		prefix := "-A " + ChainDNSGuard + " -i work "
		bypass := prefix + "-s 192.0.2.10/32 -p " + proto + " --dport 53 -j RETURN"
		reject := prefix + "-p " + proto + " --dport 53 -j REJECT"
		if !strings.Contains(raw, reject) || strings.Index(raw, bypass) < 0 || strings.Index(raw, bypass) > strings.Index(raw, reject) ||
			!strings.Contains(raw, prefix+"-p "+proto+" -d 192.0.2.5 --dport 15354 -m conntrack --ctdir ORIGINAL --ctorigdstport 53 --ctstate DNAT -j RETURN") {
			t.Fatalf("legacy scope DNS guard is missing or out of order:\n%s", raw)
		}
	}
	const tcpDNS = "-A " + ChainTCP + " -p tcp -m tcp --dport 53 -j RETURN"
	const appBypass = "-A " + ChainQUIC + " -i work -s 192.0.2.11/32 -p tcp -j RETURN"
	const forwardDrop = "-A " + ChainQUIC + " -i work -p tcp -m conntrack --ctdir ORIGINAL --ctorigdst 10.77.0.80/32 ! --ctorigdstport 53 -j DROP"
	if !strings.Contains(raw, tcpDNS) || !strings.Contains(raw, forwardDrop) || strings.Index(raw, appBypass) < 0 ||
		strings.Index(raw, appBypass) > strings.Index(raw, forwardDrop) {
		t.Fatalf("legacy TCP fallback missing or out of order:\n%s", raw)
	}
	if got, want := p.InterfaceRuleCount(), strings.Count(raw, " -i ")+2; got != want {
		t.Fatalf("firewall rule count = %d, want %d", got, want)
	}
}

func TestOpenWrtScopeLegacyDNSListenerGuard(t *testing.T) {
	const originalDNAT = " -m conntrack --ctdir ORIGINAL --ctorigdstport 53 --ctstate DNAT"
	for _, tc := range []struct {
		name                 string
		dnsPort, scopePort   uint16
		encrypted, guardOnly bool
	}{
		{"encrypted DNS allowed", 15353, 15354, false, false},
		{"scope guard only", 15353, 15354, false, true},
		{"scoped listener on 853", 15353, 853, true, false},
		{"ordinary listener on 853", 853, 15354, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testScopePlan()
			p.DNSPort, p.BlockEncryptedDNS, p.ScopeGuardOnly = tc.dnsPort, tc.encrypted, tc.guardOnly
			addr := p.OpenWrtScope.DNSListen.Addr()
			p.OpenWrtScope.DNSListen = netip.AddrPortFrom(addr, tc.scopePort)
			if !slices.Contains(p.Jumps(), Jump{"filter", "INPUT", ChainDNSGuard}) {
				t.Fatal("DNS guard must run in INPUT")
			}
			raw := p.Render()
			for _, proto := range []string{"udp", "tcp"} {
				listener := fmt.Sprintf("-p %s -d %s --dport %d", proto, addr, tc.scopePort)
				reject := strings.Index(raw, "-A "+ChainDNSGuard+" "+listener+" -j REJECT\n")
				if reject < 0 {
					t.Fatalf("missing reject for direct %s to the scoped DNS listener:\n%s", proto, raw)
				}
				allow := strings.Index(raw, "-A "+ChainDNSGuard+" -i work "+listener+originalDNAT+" -j RETURN\n")
				if (allow >= 0) == tc.guardOnly || allow > reject {
					t.Errorf("scoped DNS DNAT exception is incorrect or out of order:\n%s", raw)
				}
				if tc.encrypted && tc.scopePort == 853 {
					encrypted := strings.Index(raw, "-A "+ChainDNSGuard+" -i work -p "+proto+" --dport 853 -j REJECT\n")
					if encrypted < reject {
						t.Errorf("scoped listener must be handled before the general port 853 reject:\n%s", raw)
					}
				}
				if tc.encrypted && tc.dnsPort == 853 {
					ordinary := " -i family -p " + proto + " --dport 853"
					legacyAllow := strings.Index(raw, "-A "+ChainDNSGuard+ordinary+originalDNAT+" -j RETURN\n")
					legacyReject := strings.Index(raw, "-A "+ChainDNSGuard+ordinary+" -j REJECT\n")
					if legacyAllow < reject || legacyReject < legacyAllow ||
						!strings.Contains(raw, "-A "+ChainQUIC+ordinary+originalDNAT+" -j REJECT\n") {
						t.Errorf("ordinary port 853 DNAT exception or forwarding reject changed:\n%s", raw)
					}
				}
			}
			if got, want := p.InterfaceRuleCount(), strings.Count(raw, " -i ")+2; got != want {
				t.Fatalf("firewall rule count = %d, want %d", got, want)
			}
		})
	}
}
