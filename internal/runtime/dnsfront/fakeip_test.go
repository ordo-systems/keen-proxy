package dnsfront

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestFakeIPSocketAnswersAndRealResolution(t *testing.T) {
	real := netip.MustParseAddr("203.0.113.11")
	synthetic := netip.MustParseAddr("198.18.0.2")
	cfg := Config{
		Upstreams: []model.Upstream{fakeUpstream(t, real.String())},
		Blocked:   func(name string) bool { return normalizeName(name) == "blocked.test" },
		FakeIP: func(peer netip.Addr) FakeIPPolicy {
			assert.True(t, peer.IsLoopback(), "incorrect DNS client")
			return FakeIPPolicy{
				AllowReal: func(ip netip.Addr) bool { return ip == real },
				Address: func(name string) (netip.Addr, bool) {
					return synthetic, name == "example.test"
				},
			}
		},
	}
	s := startServer(t, cfg)
	for _, network := range []string{"tcp", "udp"} {
		resp := query(t, s.Addr(), network, "EXAMPLE.test", dns.TypeA)
		require.Equal(t, synthetic.String(), firstA(resp), "%s FakeIP: %v", network, resp)
		require.LessOrEqual(t, resp.Answer[0].Header().Ttl, uint32(30), "%s FakeIP: %v", network, resp)
		require.Equal(t, "0.0.0.0", firstA(query(t, s.Addr(), network, "blocked.test", dns.TypeA)), "block bypassed")
		for _, name := range []string{"sub.example.test", "ordinary.test"} {
			require.Equal(t, real.String(), firstA(query(t, s.Addr(), network, name, dns.TypeA)), "%s %s: want real address", network, name)
		}
	}
	req := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	resolved, err := s.ResolveFakeIP(context.Background(), req, netip.AddrPort{}, func(ip netip.Addr) bool { return ip == real })
	require.NoError(t, err, "real resolution: %v", resolved)
	require.Equal(t, real.String(), firstA(resolved), "real resolution: %v", resolved)
	cfg.FakeIP = nil
	excluded := startServer(t, cfg)
	require.Equal(t, real.String(), firstA(query(t, excluded.Addr(), "udp", "example.test", dns.TypeA)), "excluded client")
}

func TestFakeIPPreservesIneligibleAnswers(t *testing.T) {
	real := netip.MustParseAddr("203.0.113.11")
	synthetic := netip.MustParseAddr("198.18.0.1")
	escaped := netip.MustParseAddr("192.168.1.1")
	a := func(name string, ip netip.Addr) dns.RR {
		return &dns.A{Hdr: dns.RR_Header{Name: name, Class: dns.ClassINET, Rrtype: dns.TypeA, Ttl: 60}, A: ip.AsSlice()}
	}
	alias := &dns.CNAME{Hdr: dns.RR_Header{Name: "alias.test.", Class: dns.ClassINET, Rrtype: dns.TypeCNAME, Ttl: 10}, Target: "target.test."}
	ad := func(reqAD, respAD bool) func(*dns.Msg, *dns.Msg) {
		return func(q, r *dns.Msg) {
			q.AuthenticatedData, r.AuthenticatedData = reqAD, respAD
			r.Answer = []dns.RR{alias, a("target.test.", real)}
		}
	}
	for _, tc := range []struct {
		name    string
		set     func(*dns.Msg, *dns.Msg)
		rewrite bool
	}{
		{"terminal A", func(_ *dns.Msg, r *dns.Msg) { r.Answer = []dns.RR{alias, a("target.test.", real)} }, true},
		{"unrelated answer", func(_ *dns.Msg, r *dns.Msg) { r.Answer = []dns.RR{alias, a("unrelated.test.", real)} }, false},
		{"mixed public and private", func(_ *dns.Msg, r *dns.Msg) { r.Answer = []dns.RR{a("alias.test.", real), a("alias.test.", escaped)} }, false},
		{"DNSSEC", func(q, r *dns.Msg) { q.SetEdns0(1232, true); r.Answer = []dns.RR{a("alias.test.", real)} }, false},
		{"AD request and response", ad(true, true), false},
		{"AD request only", ad(true, false), true},
		{"AD response only", ad(false, true), true},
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
			policy := FakeIPPolicy{Address: func(name string) (netip.Addr, bool) {
				return synthetic, name == "alias.test"
			}, AllowReal: func(ip netip.Addr) bool { return ip == real }}
			got, rewritten := rewriteFakeIP(q, r, time.Now(), policy)
			require.Equal(t, tc.rewrite, rewritten, "unexpected result %v: %v", rewritten, got)
			if !rewritten {
				require.Same(t, r, got, "unexpected result %v: %v", rewritten, got)
			}
			if rewritten && q.Question[0].Qtype == dns.TypeA {
				require.Equal(t, synthetic.String(), firstA(got), "synthetic alias result: %v", got)
				require.LessOrEqual(t, got.Answer[0].Header().Ttl, uint32(10), "synthetic alias result: %v", got)
			} else if rewritten {
				require.Empty(t, got.Answer, "unintended hints: %v", got)
			}
		})
	}
	for _, rr := range []string{"ordinary.test. 60 IN HTTPS 1 target.test. ipv4hint=203.0.113.11", "ordinary.test. 60 IN SVCB 1 target.test."} {
		record, err := dns.NewRR(rr)
		require.NoError(t, err)
		q := new(dns.Msg).SetQuestion(record.Header().Name, record.Header().Rrtype)
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{record}
		policy := FakeIPPolicy{Address: func(name string) (netip.Addr, bool) { return synthetic, name == "alias.test" }}
		result, ok := rewriteFakeIP(q, r, time.Now(), policy)
		require.False(t, ok, "unselected HTTPS/SVCB changed: %v", result)
		require.Same(t, r, result, "unselected HTTPS/SVCB changed: %v", result)
	}
}
