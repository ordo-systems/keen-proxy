package domaincache

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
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
		require.True(t, late.Deadline.Equal(at(14)), "late observation publication = %+v, want deadline %v", late, at(14))
		require.Equal(t, latest.Revision+1, late.Revision, "late observation publication = %+v, want one advance", late)
		p := c.Projection(nil)
		require.Len(t, p.Records, 1, "late publication did not match the live projection: %+v", p)
		require.Equal(t, late.Revision, p.Revision, "late publication did not match the live projection: %+v", p)
		r := p.Records[0]
		require.Equal(t, "resolved", r.Source, "late observation replaced newest answer metadata: %+v", r)
		require.Equal(t, "latest attempt failed", r.Error, "late observation replaced attempt error: %+v", r)
		require.True(t, r.AttemptedAt.Equal(at(5)), "late observation replaced AttemptedAt: %+v", r)
		require.True(t, r.CheckedAt.Equal(at(4)), "late observation replaced CheckedAt: %+v", r)
		require.True(t, r.ObservedAt.Equal(at(2)), "late observation replaced ObservedAt: %+v", r)
		require.True(t, r.AnswerExpiresAt.Equal(at(24)), "late observation replaced AnswerExpiresAt: %+v", r)
		require.True(t, r.RenewAt.Equal(at(19)), "late observation replaced RenewAt: %+v", r)
		require.Len(t, r.Addresses, 3, "late observation projection = %+v, want three live IPs", r.Addresses)
		want := []Address{
			{IP: "198.51.100.1", ExpiresAt: at(8)},
			{IP: "198.51.100.2", ExpiresAt: at(24)},
			{IP: "198.51.100.4", ExpiresAt: at(14)},
		}
		for i, a := range want {
			require.Equal(t, a.IP, r.Addresses[i].IP, "address %d = %+v", i, r.Addresses[i])
			require.True(t, r.Addresses[i].ExpiresAt.Equal(a.ExpiresAt), "address %d = %+v, want expiry %v", i, r.Addresses[i], a.ExpiresAt)
		}

		now, afterRead = at(8), at(8)
		stale := c.ObserveAtState(name, answer("order.test. 60 IN A 198.51.100.5"), "resolved", at(3))
		require.Equal(t, late.Revision, stale.Revision, "stale service answer changed the publication: %+v", stale)
		require.True(t, stale.Deadline.IsZero(), "stale service answer changed the publication: %+v", stale)
		p = c.Projection(nil)
		require.Equal(t, late.Revision+1, p.Revision, "the next read did not publish the independent expiry: %+v", p)
		require.Len(t, p.Records, 1, "the next read did not publish the independent expiry: %+v", p)
		require.Len(t, p.Records[0].Addresses, 2, "the next read did not publish the independent expiry: %+v", p)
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
				require.Len(t, records, 1, "over-limit answer was not retained as limited: %+v", records)
				require.True(t, records[0].Limited, "over-limit answer was not retained as limited: %+v", records)
				require.Len(t, records[0].Addresses, 32, "over-limit answer was not retained as limited: %+v", records)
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
				require.Len(t, records, 1, "alias record not published: %+v", records)
				r := records[0]
				require.Len(t, r.Addresses, 32, "wire-order cap or expiry boundary violated: %+v", r)
				require.Equal(t, tc.limited, r.Limited, "wire-order cap or expiry boundary violated: %+v", r)
				require.True(t, r.HadAddresses, "wire-order cap or expiry boundary violated: %+v", r)
				expiry, ok := addressExpiry(r, "203.0.113.250")
				require.True(t, ok, "the early live A did not retain the chain TTL: %v", expiry)
				require.True(t, expiry.Equal(at(12)), "the early live A did not retain the chain TTL: %v", expiry)
				_, ok = addressExpiry(r, "203.0.113.251")
				require.False(t, ok, "a duplicate extended the first A's expired TTL")
				require.True(t, r.AnswerExpiresAt.Equal(at(3)), "cached and published answer timing disagreed: expiry=%v renew=%v publication=%+v", r.AnswerExpiresAt, r.RenewAt, pub)
				require.True(t, r.RenewAt.Equal(start.Add(1500*time.Millisecond)), "cached and published answer timing disagreed: expiry=%v renew=%v publication=%+v", r.AnswerExpiresAt, r.RenewAt, pub)
				require.True(t, pub.Deadline.Equal(at(12)), "cached and published answer timing disagreed: expiry=%v renew=%v publication=%+v", r.AnswerExpiresAt, r.RenewAt, pub)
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
		require.Len(t, p.Records, 1, "window record not published: %+v", p)
		r := p.Records[0]
		require.True(t, r.OpeningAt.Equal(at(5)), "opening = %v..%v, want %v..%v", r.OpeningAt, r.OpeningUntil, at(5), at(8))
		require.True(t, r.OpeningUntil.Equal(at(8)), "opening = %v..%v, want %v..%v", r.OpeningAt, r.OpeningUntil, at(5), at(8))
		require.True(t, p.PromotionDeadline.IsZero(), "pending promotion = %v, want zero", p.PromotionDeadline)
		now = at(5)
		p = c.Projection(nil)
		require.Len(t, p.Records, 1, "window record lost during promotion: %+v", p)
		r = p.Records[0]
		expiry, ok := addressExpiry(r, "203.0.113.4")
		require.True(t, ok, "the first still-live reserve was not promoted: %+v", r)
		require.True(t, expiry.Equal(at(17)), "the first still-live reserve was not promoted: %+v", r)
		_, ok = addressExpiry(r, "203.0.113.3")
		require.False(t, ok, "the shortest-lived reserve jumped ahead of the first live reserve")
		require.Equal(t, uint64(1), p.Promotions, "promotion or disappearance of the opening window was lost: %+v", p)
		require.True(t, p.PromotionDeadline.Equal(at(17)), "promotion or disappearance of the opening window was lost: %+v", p)
		require.True(t, r.OpeningAt.IsZero(), "promotion or disappearance of the opening window was lost: %+v", p)
		require.True(t, r.OpeningUntil.IsZero(), "promotion or disappearance of the opening window was lost: %+v", p)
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
				require.True(t, d.OpeningAt.Equal(at(tc.wantAt)), "opening = %v..%v, want %v..%v", d.OpeningAt, d.OpeningUntil, at(tc.wantAt), at(tc.wantUntil))
				require.True(t, d.OpeningUntil.Equal(at(tc.wantUntil)), "opening = %v..%v, want %v..%v", d.OpeningAt, d.OpeningUntil, at(tc.wantAt), at(tc.wantUntil))
			})
		}
	})
}
