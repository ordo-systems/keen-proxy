package netfilter

import (
	"context"
	"fmt"
	"slices"
	"testing"
)

type firewallCheckExit struct {
	code int
	text string
}

func (e firewallCheckExit) ExitCode() int { return e.code }
func (e firewallCheckExit) Error() string { return e.text }

func TestFirewallCheckDiagnosticOrder(t *testing.T) {
	const (
		dns   = "iptables -w -t nat -C PREROUTING -j KEENPROXY_DNS"
		pool  = "iptables -w -t filter -C KEENPROXY_QUIC -d 198.18.0.0/15 -j REJECT"
		scope = "nft list table inet fw4"
	)
	calls := []nftTestCall{
		{args: "iptables -w -t nat -C PREROUTING -j KEENPROXY_TCP"},
		{args: dns},
		{args: "iptables -w -t filter -C FORWARD -j KEENPROXY_QUIC"},
		{args: "iptables -w -t filter -C INPUT -j KEENPROXY_DNS_GUARD"},
		{args: "iptables -w -t filter -C FORWARD -j KEENPROXY_DNS_GUARD"},
		{args: "iptables -w -t mangle -C PREROUTING -j KEENPROXY_UDP"},
		{args: pool},
		{args: scope},
	}
	dnsErr := firewallCheckExit{1, "DNS jump check failed"}
	poolErr := firewallCheckExit{1, "pool rejection check failed"}
	scopeErr := firewallCheckExit{1, "fw4 query failed"}
	for _, tc := range []struct {
		name  string
		errs  map[string]error
		count int
		want  CheckFailure
	}{
		{
			name:  "jump before pool and scope",
			errs:  map[string]error{dns: dnsErr, pool: poolErr, scope: scopeErr},
			count: 2,
			want:  CheckFailure{Table: "nat", Chain: "PREROUTING", Target: "KEENPROXY_DNS", ExitCode: 1, Reason: "check_failed", Error: "DNS jump check failed"},
		},
		{
			name:  "jump command status",
			errs:  map[string]error{dns: firewallCheckExit{4, "DNS jump resource failure"}, pool: poolErr},
			count: 2,
			want:  CheckFailure{Table: "nat", Chain: "PREROUTING", Target: "KEENPROXY_DNS", ExitCode: 4, Reason: "command_failed", Error: "DNS jump resource failure"},
		},
		{
			name:  "pool after jumps before scope",
			errs:  map[string]error{pool: poolErr, scope: scopeErr},
			count: 7,
			want:  CheckFailure{Table: "filter", Chain: "KEENPROXY_QUIC", Target: "REJECT", ExitCode: 1, Reason: "check_failed", Error: "pool rejection check failed"},
		},
		{
			name:  "pool command status",
			errs:  map[string]error{pool: firewallCheckExit{4, "pool rejection resource failure"}},
			count: 7,
			want:  CheckFailure{Table: "filter", Chain: "KEENPROXY_QUIC", Target: "REJECT", ExitCode: 4, Reason: "command_failed", Error: "pool rejection resource failure"},
		},
		{
			name:  "pool cancellation retains exit code",
			errs:  map[string]error{pool: fmt.Errorf("%w: %w", poolErr, context.Canceled)},
			count: 7,
			want:  CheckFailure{Table: "filter", Chain: "KEENPROXY_QUIC", Target: "REJECT", ExitCode: 1, Reason: "canceled", Error: "pool rejection check failed: context canceled"},
		},
		{
			name:  "scope after jumps and pool",
			errs:  map[string]error{scope: scopeErr},
			count: 8,
			want:  CheckFailure{Table: "ip keenproxy_scope", Chain: "scope hooks", ExitCode: 1, Reason: "command_failed", Error: "openwrt_scope requires nftables and the OpenWrt fw4 table: fw4 query failed"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &nftTestRunner{errs: tc.errs}
			f := &Firewall{Run: r, IPTables: "iptables"}
			p := testScopePlan()
			p.FakeIP = true
			if got := f.Check(t.Context(), p); got == nil || *got != tc.want {
				t.Fatalf("Check = %+v; want %+v", got, tc.want)
			}
			if want := calls[:tc.count]; !slices.Equal(r.calls, want) {
				t.Fatalf("check calls = %v; want %v", r.calls, want)
			}
		})
	}
}
