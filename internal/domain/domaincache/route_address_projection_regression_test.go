package domaincache

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestRouteAddressProjectionRegression(t *testing.T) {
	received := time.Unix(70000, 0).UTC()
	const query = "  ROOT.Test. \t"
	ip := netip.MustParseAddr
	check := func(t *testing.T, m *dns.Msg, elapsed time.Duration, want []netip.Addr, wantCacheable, wantOverLimit bool) {
		t.Helper()
		got, cacheable, overLimit := RouteAddresses(query, m, received, received.Add(elapsed))
		if !reflect.DeepEqual(got, want) || cacheable != wantCacheable || overLimit != wantOverLimit {
			t.Errorf("route addresses = %v, cacheable = %t, over limit = %t; want %v, %t, %t",
				got, cacheable, overLimit, want, wantCacheable, wantOverLimit)
		}
	}

	t.Run("terminal_wire_order", func(t *testing.T) {
		m := answer(
			"leaf.test. 50 CH A 203.0.113.240",
			"root.test. 50 IN A 203.0.113.241",
			"leaf.test. 10 IN A 203.0.113.9",
			"other.test. 50 IN A 203.0.113.243",
			"edge.test. 50 IN A 203.0.113.244",
			"LEAF.test. 0 IN A 203.0.113.2",
			"leaf.test. 50 IN AAAA 2001:db8::1",
			"edge.test. 6 IN CNAME LeAf.test.",
			"RoOt.test. 20 IN CNAME edge.test.",
			"leaf.test. 0 IN A 203.0.113.9",
		)
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "leaf.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
			A:   ip("2001:db8::2").AsSlice(),
		})
		check(t, m, 4*time.Second, []netip.Addr{ip("203.0.113.9"), ip("203.0.113.2")}, true, false)
	})

	for _, tt := range []struct {
		name      string
		lines     []string
		elapsed   time.Duration
		want      []netip.Addr
		cacheable bool
	}{
		{
			name: "fresh_duplicate_is_cacheable", elapsed: 2 * time.Second,
			lines: []string{"root.test. 1 IN A 192.0.2.7", "root.test. 30 IN A 192.0.2.7"},
			want:  []netip.Addr{ip("192.0.2.7")}, cacheable: true,
		},
		{
			name: "just_before_expiry", elapsed: 5*time.Second - time.Nanosecond,
			lines: []string{"root.test. 5 IN A 192.0.2.8"},
			want:  []netip.Addr{ip("192.0.2.8")}, cacheable: true,
		},
		{
			name: "exact_expiry_is_transaction_only", elapsed: 5 * time.Second,
			lines: []string{"root.test. 5 IN A 192.0.2.8"},
			want:  []netip.Addr{ip("192.0.2.8")},
		},
		{
			name:  "zero_address_ttl_is_transaction_only",
			lines: []string{"root.test. 0 IN A 192.0.2.9"},
			want:  []netip.Addr{ip("192.0.2.9")},
		},
		{
			name: "shortest_link_controls_cacheability", elapsed: 3 * time.Second,
			lines: []string{"root.test. 40 IN CNAME edge.test.", "edge.test. 3 IN CNAME leaf.test.", "leaf.test. 60 IN A 192.0.2.10"},
			want:  []netip.Addr{ip("192.0.2.10")},
		},
		{
			name:  "zero_link_ttl_is_transaction_only",
			lines: []string{"root.test. 0 IN CNAME leaf.test.", "leaf.test. 30 IN A 192.0.2.11"},
			want:  []netip.Addr{ip("192.0.2.11")},
		},
		{
			name:  "cycle_has_no_terminal_address",
			lines: []string{"root.test. 30 IN CNAME edge.test.", "edge.test. 30 IN CNAME root.test.", "root.test. 30 IN A 192.0.2.12"},
		},
		{name: "empty_answer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			check(t, answer(tt.lines...), tt.elapsed, tt.want, tt.cacheable, false)
		})
	}

	var first32 []string
	var want32 []netip.Addr
	for octet := 32; octet >= 1; octet-- {
		address := netip.AddrFrom4([4]byte{198, 51, 100, byte(octet)})
		first32 = append(first32, fmt.Sprintf("root.test. 30 IN A %s", address))
		want32 = append(want32, address)
	}
	t.Run("exactly_32_distinct_with_duplicate", func(t *testing.T) {
		m := answer(first32...)
		m.Answer = append(m.Answer, answer("root.test. 0 IN A 198.51.100.32").Answer[0])
		check(t, m, 0, want32, true, false)
	})
	t.Run("33rd_distinct_rejects_even_with_zero_ttl", func(t *testing.T) {
		m := answer(first32...)
		m.Answer = append(m.Answer, answer("root.test. 0 IN A 198.51.100.33").Answer[0])
		check(t, m, 0, nil, false, true)
	})
}
