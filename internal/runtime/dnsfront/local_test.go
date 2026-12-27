package dnsfront

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestLocalRecordOwnsNameBeforeBlockingFakeIPAndUpstream(t *testing.T) {
	var observed, blocks atomic.Int32
	records := model.DNS{Records: []model.DNSRecord{
		{Name: "nas.home.arpa", IP: "192.168.1.10"},
		{Name: "*.net", IP: "192.168.1.20"},
	}}
	s := startServer(t, Config{
		Upstreams:   []model.Upstream{fakeUpstream(t, "203.0.113.1")},
		LocalRecord: records.LocalDNS().Lookup,
		DropAAAA:    true,
		Blocked:     func(name string) bool { return normalizeName(name) == "nas.home.arpa" },
		BlockReason: func(name string) string {
			if normalizeName(name) == "use-application-dns.net" {
				return "firefox-canary"
			}
			return "list"
		},
		OnBlock:  func(string, string, string) { blocks.Add(1) },
		StripECH: func(string) bool { return true },
		FakeIP: func(netip.Addr) FakeIPPolicy {
			return FakeIPPolicy{
				AllowReal: func(netip.Addr) bool { return true },
				Address:   func(string) (netip.Addr, bool) { return netip.MustParseAddr("198.18.0.2"), true },
			}
		},
		Observe: func(string, *dns.Msg, time.Time) AnswerRoute {
			observed.Add(1)
			return AnswerRoute{Check: func() bool { return false }}
		},
	})
	for _, network := range []string{"udp", "tcp"} {
		r := query(t, s.Addr(), network, "NAS.home.arpa", dns.TypeA)
		require.Equal(t, dns.RcodeSuccess, r.Rcode)
		require.Len(t, r.Answer, 1)
		require.Equal(t, "192.168.1.10", firstA(r))
		require.Equal(t, "NAS.home.arpa.", r.Answer[0].Header().Name)
		require.Equal(t, uint32(localTTL), r.Answer[0].Header().Ttl)
		require.Equal(t, "192.168.1.20", firstA(query(t, s.Addr(), network, "a.b.net", dns.TypeA)))
		for _, typ := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeTXT, dns.TypeANY} {
			r := query(t, s.Addr(), network, "nas.home.arpa", typ)
			require.Equal(t, dns.RcodeSuccess, r.Rcode, dns.TypeToString[typ])
			require.Empty(t, r.Answer, dns.TypeToString[typ])
		}
		require.Equal(t, dns.RcodeNameError, query(t, s.Addr(), network, "use-application-dns.net", dns.TypeA).Rcode)
	}
	require.Zero(t, observed.Load(), "local answers must not reach routing")
	require.Zero(t, blocks.Load(), "local answers are not blocks")
	require.Equal(t, "0.0.0.0", firstA(query(t, s.Addr(), "udp", "other.test", dns.TypeA)), "unmatched names keep the block policy")
}

// Clients can still dial a synthetic address issued before the record existed.
func TestFakeIPRecoveryUsesLocalRecord(t *testing.T) {
	observed := 0
	records := model.DNS{Records: []model.DNSRecord{{Name: "*.example.test", IP: "203.0.113.10"}, {Name: "nas.lan.test", IP: "192.168.1.10"}, {Name: "*.net", IP: "203.0.113.20"}}}
	s := New(Config{
		LocalRecord: records.LocalDNS().Lookup,
		Blocked:     func(string) bool { return true },
		BlockReason: func(name string) string {
			if normalizeName(name) == "use-application-dns.net" {
				return "firefox-canary"
			}
			return ""
		},
		Observe: func(string, *dns.Msg, time.Time) AnswerRoute {
			observed++
			return AnswerRoute{}
		},
	})
	publicOnly := func(ip netip.Addr) bool { return !ip.IsPrivate() }
	recover := func(name string) (*dns.Msg, error) {
		return s.ResolveFakeIP(t.Context(), new(dns.Msg).SetQuestion(name, dns.TypeA), netip.AddrPort{}, publicOnly)
	}
	resp, err := recover("work.example.test.")
	require.NoError(t, err)
	require.Equal(t, "203.0.113.10", firstA(resp))
	require.Zero(t, observed)
	for _, name := range []string{"example.test.", "use-application-dns.net.", "nas.lan.test."} {
		_, err := recover(name)
		require.Error(t, err, "%s: blocked, canary and disallowed answers are not destinations", name)
	}
}
