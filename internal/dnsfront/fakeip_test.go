package dnsfront

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/fakeip"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestFakeIPSocketAnswersAndRealResolution(t *testing.T) {
	real := netip.MustParseAddr("203.0.113.11")
	synthetic := netip.MustParseAddr("198.18.0.2")
	cfg := Config{
		Upstreams: []model.Upstream{fakeUpstream(t, real.String())},
		Blocked:   func(name string) bool { return normalizeName(name) == "blocked.test" },
		FakeIP: func(peer netip.Addr) FakeIPPolicy {
			if !peer.IsLoopback() {
				t.Error("incorrect DNS client")
			}
			return FakeIPPolicy{
				AllowReal: func(ip netip.Addr) bool { return ip == real },
				Allocate: func(name string) (netip.Addr, error) {
					if name != "example.test" {
						t.Errorf("allocated for %q", name)
					}
					return synthetic, nil
				},
			}
		},
	}
	s := startServer(t, cfg)
	for _, network := range []string{"tcp", "udp"} {
		resp := query(t, s.Addr(), network, "EXAMPLE.test", dns.TypeA)
		if ip := firstA(resp); ip != synthetic.String() || resp.Answer[0].Header().Ttl > 30 {
			t.Fatalf("%s FakeIP: %v", network, resp)
		}
		if ip := firstA(query(t, s.Addr(), network, "blocked.test", dns.TypeA)); ip != "0.0.0.0" {
			t.Fatalf("block bypassed: %q", ip)
		}
	}
	req := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	resolved, err := s.ResolveFakeIP(context.Background(), req, netip.AddrPort{}, func(ip netip.Addr) bool { return ip == real })
	if err != nil || firstA(resolved) != real.String() {
		t.Fatalf("real resolution: %v %v", resolved, err)
	}
	cfg.FakeIP = nil
	excluded := startServer(t, cfg)
	if ip := firstA(query(t, excluded.Addr(), "udp", "example.test", dns.TypeA)); ip != real.String() {
		t.Fatalf("excluded client: %q", ip)
	}
}

func TestFakeIPPreservesIneligibleAnswers(t *testing.T) {
	real := netip.MustParseAddr("203.0.113.11")
	synthetic := netip.MustParseAddr("198.18.0.1")
	escaped := netip.MustParseAddr("192.168.1.1")
	a := func(name string, ip netip.Addr) dns.RR {
		return &dns.A{Hdr: dns.RR_Header{Name: name, Class: dns.ClassINET, Rrtype: dns.TypeA, Ttl: 60}, A: ip.AsSlice()}
	}
	alias := &dns.CNAME{Hdr: dns.RR_Header{Name: "alias.test.", Class: dns.ClassINET, Rrtype: dns.TypeCNAME, Ttl: 10}, Target: "target.test."}
	for _, tc := range []struct {
		name    string
		set     func(*dns.Msg, *dns.Msg)
		rewrite bool
	}{
		{"terminal A", func(_ *dns.Msg, r *dns.Msg) { r.Answer = []dns.RR{alias, a("target.test.", real)} }, true},
		{"unrelated answer", func(_ *dns.Msg, r *dns.Msg) { r.Answer = []dns.RR{alias, a("unrelated.test.", real)} }, false},
		{"mixed public and private", func(_ *dns.Msg, r *dns.Msg) { r.Answer = []dns.RR{a("alias.test.", real), a("alias.test.", escaped)} }, false},
		{"DNSSEC", func(q, r *dns.Msg) { q.SetEdns0(1232, true); r.Answer = []dns.RR{a("alias.test.", real)} }, false},
		{"authoritative denial", func(_ *dns.Msg, r *dns.Msg) { r.Rcode = dns.RcodeNameError }, false},
		{"resolver failure", func(_ *dns.Msg, r *dns.Msg) { r.Rcode = dns.RcodeServerFailure }, false},
		{"HTTPS hints", func(q, r *dns.Msg) {
			q.Question[0].Qtype = dns.TypeHTTPS
			r.SetReply(q)
			r.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{Hdr: dns.RR_Header{Name: "alias.test.", Class: dns.ClassINET, Rrtype: dns.TypeHTTPS, Ttl: 60}, Priority: 1, Target: "target.test."}}}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := new(dns.Msg).SetQuestion("alias.test.", dns.TypeA)
			r := new(dns.Msg).SetReply(q)
			tc.set(q, r)
			called := 0
			policy := FakeIPPolicy{Allocate: func(name string) (netip.Addr, error) {
				called++
				if name != "alias.test" {
					t.Fatalf("allocated name %q", name)
				}
				return synthetic, nil
			}, AllowReal: func(ip netip.Addr) bool { return ip == real }}
			got, rewritten := rewriteFakeIP(q, r, time.Now(), policy)
			if rewritten != tc.rewrite || !rewritten && got != r {
				t.Fatalf("unexpected result %v: %v", rewritten, got)
			}
			if rewritten && q.Question[0].Qtype == dns.TypeA {
				if called != 1 || firstA(got) != synthetic.String() || got.Answer[0].Header().Ttl > 10 {
					t.Fatalf("synthetic alias result: %v", got)
				}
			} else if called != 0 || rewritten && len(got.Answer) != 0 {
				t.Fatalf("unintended allocation or hints: %v", got)
			}
		})
	}
	q := new(dns.Msg).SetQuestion("alias.test.", dns.TypeA)
	r := new(dns.Msg).SetReply(q)
	r.Answer = []dns.RR{a("alias.test.", real)}
	policy := FakeIPPolicy{Allocate: func(string) (netip.Addr, error) { return netip.Addr{}, fakeip.ErrExhausted }, AllowReal: func(netip.Addr) bool { return true }}
	if result, ok := rewriteFakeIP(q, r, time.Now(), policy); ok || firstA(result) != real.String() {
		t.Fatalf("pool exhaustion lost normal DNS: %v", result)
	}
}
