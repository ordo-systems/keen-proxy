package domaincache

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestAnswerPublicationRegression(t *testing.T) {
	start := time.Unix(70000, 0).UTC()
	at := func(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }

	t.Run("late observation preserves latest state", func(t *testing.T) {
		now, afterRead := at(0), at(0)
		c := New(func() time.Time {
			current := now
			now = afterRead
			return current
		})
		const name = "order.test"
		c.ObserveAt(name, answer("order.test. 8 IN A 198.51.100.1"), "observed", at(0))
		now, afterRead = at(4), at(4)
		latest := c.ObserveAtState(name, answer("order.test. 20 IN A 198.51.100.2"), "resolved", at(4))
		c.SetErrorAt(name, "latest attempt failed", at(5))

		// The first IP is live when parsed but expires just as the older reply
		// commits. It must not shorten the returned publication window.
		now, afterRead = at(5), at(6)
		late := c.ObserveAtState(name, answer(
			"order.test. 4 IN A 198.51.100.3",
			"order.test. 12 IN A 198.51.100.4",
		), "observed", at(2))
		if !late.Deadline.Equal(at(14)) || late.Revision != latest.Revision+1 {
			t.Fatalf("late observation publication = %+v, want one advance with deadline %v", late, at(14))
		}
		p := c.Projection(nil)
		if len(p.Records) != 1 || p.Revision != late.Revision {
			t.Fatalf("late publication did not match the live projection: %+v", p)
		}
		r := p.Records[0]
		if r.Source != "resolved" || r.Error != "latest attempt failed" || !r.AttemptedAt.Equal(at(5)) ||
			!r.CheckedAt.Equal(at(4)) || !r.ObservedAt.Equal(at(2)) || !r.AnswerExpiresAt.Equal(at(24)) || !r.RenewAt.Equal(at(19)) {
			t.Fatalf("late observation replaced the newest successful answer or attempt metadata: %+v", r)
		}
		if len(r.Addresses) != 3 {
			t.Fatalf("late observation projection = %+v, want three live IPs", r.Addresses)
		}
		want := []Address{
			{IP: "198.51.100.1", ExpiresAt: at(8)},
			{IP: "198.51.100.2", ExpiresAt: at(24)},
			{IP: "198.51.100.4", ExpiresAt: at(14)},
		}
		for i, a := range want {
			if r.Addresses[i].IP != a.IP || !r.Addresses[i].ExpiresAt.Equal(a.ExpiresAt) {
				t.Fatalf("address %d = %+v, want %s expiring at %v", i, r.Addresses[i], a.IP, a.ExpiresAt)
			}
		}

		now, afterRead = at(8), at(8)
		stale := c.ObserveAtState(name, answer("order.test. 60 IN A 198.51.100.5"), "resolved", at(3))
		if stale.Revision != late.Revision || !stale.Deadline.IsZero() {
			t.Fatalf("stale service answer changed the publication: %+v", stale)
		}
		p = c.Projection(nil)
		if p.Revision != late.Revision+1 || len(p.Records) != 1 || len(p.Records[0].Addresses) != 2 {
			t.Fatalf("the next read did not publish the independent expiry: %+v", p)
		}
	})

	t.Run("late merge preserves either answer limit", func(t *testing.T) {
		lines := make([]string, 0, 33)
		for i := 1; i <= 33; i++ {
			lines = append(lines, fmt.Sprintf("limit.test. 30 IN A 198.51.100.%d", i))
		}
		full, empty := answer(lines...), answer()
		for _, tc := range []struct {
			name         string
			latest, late *dns.Msg
		}{
			{"latest limited", full, empty},
			{"late limited", empty, full},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c := New(func() time.Time { return at(2) })
				c.ObserveAt("limit.test", tc.latest, "resolved", at(2))
				c.ObserveAt("limit.test", tc.late, "observed", at(1))
				records := c.Snapshot(nil)
				if len(records) != 1 || !records[0].Limited || len(records[0].Addresses) != 32 {
					t.Fatalf("over-limit answer was not retained as limited: %+v", records)
				}
			})
		}
	})

	t.Run("wire order decides duplicates and admission", func(t *testing.T) {
		for _, tc := range []struct {
			name, spill string
			limited     bool
		}{
			{"expired spill", "target.test. 3 IN A 192.0.2.1", false},
			{"live spill", "target.test. 4 IN A 192.0.2.1", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c := New(func() time.Time { return at(3) })
				lines := []string{
					"target.test. 3 IN A 203.0.113.251",
					"target.test. 9 IN A 203.0.113.251",
					"target.test. 30 IN A 203.0.113.250",
					"target.test. 1 IN AAAA 2001:db8::1",
					"other.test. 1 IN A 203.0.113.253",
					"alias.test. 12 IN CNAME target.test.",
				}
				for i := 1; i <= 31; i++ {
					lines = append(lines, fmt.Sprintf("target.test. 30 IN A 198.51.100.%d", i))
				}
				m := answer(append(lines, tc.spill)...)
				hdr := dns.RR_Header{Name: "target.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}
				invalid := &dns.A{Hdr: hdr, A: net.ParseIP("2001:db8::2")}
				hdr.Class = dns.ClassCHAOS
				wrongClass := &dns.A{Hdr: hdr, A: net.IPv4(203, 0, 113, 254)}
				m.Answer = append([]dns.RR{invalid, wrongClass}, m.Answer...)
				pub := c.ObserveAtState("alias.test", m, "observed", at(0))
				records := c.Snapshot(nil)
				if len(records) != 1 {
					t.Fatalf("alias record not published: %+v", records)
				}
				r := records[0]
				if len(r.Addresses) != 32 || r.Limited != tc.limited || !r.HadAddresses {
					t.Fatalf("wire-order cap or expiry boundary violated: %+v", r)
				}
				if expiry, ok := addressExpiry(r, "203.0.113.250"); !ok || !expiry.Equal(at(12)) {
					t.Fatalf("the early live A did not retain the chain TTL: %v, %v", expiry, ok)
				}
				if _, ok := addressExpiry(r, "203.0.113.251"); ok {
					t.Fatal("a duplicate extended the first A's expired TTL")
				}
				if !r.AnswerExpiresAt.Equal(at(3)) || !r.RenewAt.Equal(start.Add(1500*time.Millisecond)) || !pub.Deadline.Equal(at(12)) {
					t.Fatalf("cached and published answer timing disagreed: expiry=%v renew=%v publication=%+v", r.AnswerExpiresAt, r.RenewAt, pub)
				}
			})
		}
	})

	t.Run("opening ignores equal expiry and finds shortest surviving reserve", func(t *testing.T) {
		now := at(0)
		c := New(func() time.Time { return now })
		lines := []string{
			"window.test. 20 IN A 198.51.100.1",
			"window.test. 10 IN A 198.51.100.2",
			"window.test. 5 IN A 198.51.100.3",
		}
		for i := 4; i <= 32; i++ {
			lines = append(lines, fmt.Sprintf("window.test. 30 IN A 198.51.100.%d", i))
		}
		c.ObserveAt("window.test", answer(lines...), "observed", now)
		c.ObserveAt("window.test", answer(
			"window.test. 5 IN A 203.0.113.1",
			"window.test. 4 IN A 203.0.113.2",
			"window.test. 17 IN A 203.0.113.4",
			"window.test. 8 IN A 203.0.113.3",
		), "resolved", now)
		p := c.Projection(nil)
		if len(p.Records) != 1 {
			t.Fatalf("window record not published: %+v", p)
		}
		r := p.Records[0]
		if !r.OpeningAt.Equal(at(5)) || !r.OpeningUntil.Equal(at(8)) || !p.PromotionDeadline.IsZero() {
			t.Fatalf("opening = %v..%v, pending promotion = %v; want %v..%v with no pending promotion", r.OpeningAt, r.OpeningUntil, p.PromotionDeadline, at(5), at(8))
		}
		now = at(5)
		p = c.Projection(nil)
		if len(p.Records) != 1 {
			t.Fatalf("window record lost during promotion: %+v", p)
		}
		r = p.Records[0]
		if expiry, ok := addressExpiry(r, "203.0.113.4"); !ok || !expiry.Equal(at(17)) {
			t.Fatalf("the first still-live reserve was not promoted: %+v", r)
		}
		if _, ok := addressExpiry(r, "203.0.113.3"); ok {
			t.Fatal("the shortest-lived reserve jumped ahead of the first live reserve")
		}
		if p.Promotions != 1 || !p.PromotionDeadline.Equal(at(17)) || !r.OpeningAt.IsZero() || !r.OpeningUntil.IsZero() {
			t.Fatalf("promotion or disappearance of the opening window was lost: %+v", p)
		}
	})

	t.Run("opening deadlines are not iteration order", func(t *testing.T) {
		for _, tc := range []struct {
			name              string
			secondVisibleTTL  int
			reserveTTLs       []int
			wantAt, wantUntil int
		}{
			{"latest reserve is not last", 30, []int{20, 5}, 10, 20},
			{"earliest visible expiry is not last", 15, []int{20}, 10, 20},
			{"earliest eligible reserve is not last", 30, []int{15, 20}, 10, 15},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c := New(func() time.Time { return start })
				visible := []string{
					"extrema.test. 10 IN A 198.51.100.1",
					fmt.Sprintf("extrema.test. %d IN A 198.51.100.2", tc.secondVisibleTTL),
				}
				for i := 3; i <= 32; i++ {
					visible = append(visible, fmt.Sprintf("extrema.test. 30 IN A 198.51.100.%d", i))
				}
				reserve := make([]string, 0, len(tc.reserveTTLs))
				for i, ttl := range tc.reserveTTLs {
					reserve = append(reserve, fmt.Sprintf("extrema.test. %d IN A 203.0.113.%d", ttl, i+1))
				}
				c.ObserveAt("extrema.test", answer(visible...), "observed", start)
				c.ObserveAt("extrema.test", answer(reserve...), "resolved", start)
				d := c.DeadlineMetadata(nil)
				if !d.OpeningAt.Equal(at(tc.wantAt)) || !d.OpeningUntil.Equal(at(tc.wantUntil)) {
					t.Fatalf("opening = %v..%v, want %v..%v", d.OpeningAt, d.OpeningUntil, at(tc.wantAt), at(tc.wantUntil))
				}
			})
		}
	})
}
