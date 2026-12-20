package daemon

import (
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
)

func TestProbeAnswerIPRegression(t *testing.T) {
	const root = "probe.invalid."
	const end = "end.probe.invalid."
	q := dns.Question{Name: root, Qtype: dns.TypeA, Qclass: dns.ClassINET}
	alias := func(from, to string, ttl uint32) *dns.CNAME {
		return &dns.CNAME{Hdr: dns.RR_Header{Name: from, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl}, Target: to}
	}
	addr := func(owner string, class uint16, ttl uint32, last byte) *dns.A {
		return &dns.A{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: class, Ttl: ttl}, A: net.IPv4(192, 0, 2, last)}
	}
	chain := func(hops int) []dns.RR {
		records := make([]dns.RR, 0, hops+1)
		name := root
		for i := 1; i <= hops; i++ {
			next := fmt.Sprintf("hop-%d.probe.invalid.", i)
			records = append(records, alias(name, next, 60))
			name = next
		}
		return append(records, addr(name, dns.ClassINET, 10, 30))
	}
	for _, tt := range []struct {
		name string
		rr   []dns.RR
		want netip.Addr
		ttl  uint32
	}{
		{
			name: "first_address_wins_but_later_matching_A_limits_TTL",
			rr: []dns.RR{
				addr("other.invalid.", dns.ClassINET, 0, 99),
				addr(end, dns.ClassCHAOS, 0, 98),
				addr("END.Probe.Invalid.", dns.ClassINET, 90, 21),
				addr(end, dns.ClassINET, 15, 20),
				alias(root, end, 30),
			},
			want: netip.MustParseAddr("192.0.2.21"), ttl: 15,
		},
		{
			name: "opposite_address_order_and_short_alias",
			rr:   []dns.RR{addr(end, dns.ClassINET, 15, 20), addr(end, dns.ClassINET, 90, 21), alias(root, end, 5)},
			want: netip.MustParseAddr("192.0.2.20"), ttl: 5,
		},
		{
			name: "last_permitted_owner_is_resolved",
			rr:   chain(15), want: netip.MustParseAddr("192.0.2.30"), ttl: 10,
		},
		{name: "terminal_address_beyond_owner_limit_is_not_used", rr: chain(16)},
		{name: "alias_cycle_returns_no_address_or_lifetime", rr: []dns.RR{alias(root, end, 30), alias(end, root, 40)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ttl := probeAnswerIP(q, tt.rr)
			assert.Equal(t, tt.want, got, "probeAnswerIP address")
			assert.Equal(t, tt.ttl, ttl, "probeAnswerIP TTL")
		})
	}
}
