package domaincache

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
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

func TestAnswerTerminalStopsAtRootTarget(t *testing.T) {
	now := time.Unix(70000, 0).UTC()
	const name = "alias.test"
	m := answer("alias.test. 4 IN CNAME .", ". 30 IN A 192.0.2.44")

	owner, ttl, terminal := answerTerminal(name, m)
	assert.Equal(t, "alias.test", owner, "root target terminal owner")
	assert.Equal(t, uint32(4), ttl, "root target terminal ttl")
	assert.True(t, terminal, "root target terminal")

	addresses, cacheable, overLimit := RouteAddresses(name, m, now, now)
	assert.Empty(t, addresses, "root target must not route the root owner's address")
	assert.False(t, cacheable, "root target must not be cacheable")
	assert.False(t, overLimit, "root target must not be over limit")

	c := New(func() time.Time { return now })
	c.ObserveAt(name, m, "observed", now)
	records := c.Snapshot(nil)
	require.Len(t, records, 1, "snapshot = %+v, want one empty successful answer", records)
	got := records[0]
	assert.Empty(t, got.Error, "root target must be an empty successful answer")
	assert.Empty(t, got.Addresses, "root target must be an empty successful answer")
}

func TestBackgroundVictimKeepsLiveClientInOverflow(t *testing.T) {
	const protected, reserveIP, probe = "overflow.test", "192.0.2.100", "probe.test"
	start := time.Unix(1000, 0)
	now := start
	c := New(func() time.Time { return now })
	lines := make([]string, 0, maxAddresses)
	for i := 1; i <= maxAddresses; i++ {
		lines = append(lines, fmt.Sprintf("%s. 2 IN A 192.0.2.%d", protected, i))
	}
	c.Observe(protected, answer(lines...), "observed")
	now = start.Add(time.Second)
	c.Observe(protected, answer(protected+". 60 IN A "+reserveIP), "observed")
	before, ok := recordNamed(c.Snapshot([]string{protected}), protected)
	require.True(t, ok, "fixture did not fill the visible slots and reserve a longer-lived client address")
	require.Len(t, before.Addresses, maxAddresses, "fixture did not fill the visible slots and reserve a longer-lived client address")
	require.True(t, before.OpeningAt.Equal(start.Add(2*time.Second)), "fixture did not fill the visible slots and reserve a longer-lived client address")
	_, visible := addressExpiry(before, reserveIP)
	require.False(t, visible, "reserve address was visible before the slots expired")

	// The visible client horizons expire before any pruning read promotes the
	// longer-lived observation. The protected name is older than every filler.
	now = start.Add(2 * time.Second)
	fillResolved(c, MaxRecords-1)
	res, ok := c.Reserve(probe, true)
	require.True(t, ok, "full cache refused the probe despite eligible alternatives")
	require.True(t, res.TakesSlot(), "full cache refused the probe despite eligible alternatives")
	_, stored := c.CommitAttempt(res, nil, "synthetic failure", now)
	require.True(t, stored, "admitted attempt did not commit")
	records := c.Snapshot([]string{protected, probe, "n00000.test"})
	protectedRecord, ok := recordNamed(records, protected)
	require.True(t, ok, "overflow-only protected name %q was evicted", protected)
	expiry, visible := addressExpiry(protectedRecord, reserveIP)
	require.True(t, visible, "surviving reserve address not visible")
	require.True(t, expiry.Equal(start.Add(61*time.Second)), "surviving reserve address expiry=%v, want original expiry %v", expiry, start.Add(61*time.Second))
	storedRec, ok := recordNamed(records, probe)
	require.True(t, ok, "probe result missing")
	require.Equal(t, "synthetic failure", storedRec.Error, "probe result changed: %+v", storedRec)
	require.Equal(t, MaxRecords, c.Size(), "bounded size changed")
	_, ok = recordNamed(records, "n00000.test")
	require.False(t, ok, "first eligible tied record was not evicted")
}

func TestDeadlineMetadataIndependentDeadlines(t *testing.T) {
	start := time.Unix(1000, 0)
	at := func(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }
	seed := func(c *Cache, name string, visibleTTL, reserveTTL int) {
		lines := make([]string, 0, 32)
		for i := 1; i <= 32; i++ {
			lines = append(lines, fmt.Sprintf("%s. %d IN A 198.51.100.%d", name, visibleTTL, i))
		}
		c.ObserveAt(name, answer(lines...), "observed", start)
		c.ObserveAt(name, answer(fmt.Sprintf("%s. %d IN A 203.0.113.1", name, reserveTTL)), "resolved", start)
	}
	expect := func(t *testing.T, step string, got, want Deadlines) {
		t.Helper()
		require.True(t, got.OpeningAt.Equal(want.OpeningAt), "%s: deadlines = %+v, want %+v", step, got, want)
		require.True(t, got.OpeningUntil.Equal(want.OpeningUntil), "%s: deadlines = %+v, want %+v", step, got, want)
		require.True(t, got.PromotionDeadline.Equal(want.PromotionDeadline), "%s: deadlines = %+v, want %+v", step, got, want)
	}

	t.Run("independent opening minima", func(t *testing.T) {
		c := New(func() time.Time { return start })
		expect(t, "empty cache", c.DeadlineMetadata(nil), Deadlines{})
		seed(c, "alpha.test", 10, 30)
		seed(c, "beta.test", 20, 25)
		seed(c, "tie.test", 5, 5)

		// The earliest opening and the earliest reserve expiry come from
		// different names; equal visible/reserve expiries cannot open a slot.
		all := c.DeadlineMetadata(nil)
		expect(t, "all names", all, Deadlines{OpeningAt: at(10), OpeningUntil: at(25)})
		all.OpeningAt = at(1)
		expect(t, "detached result", c.DeadlineMetadata(nil), Deadlines{OpeningAt: at(10), OpeningUntil: at(25)})
		expect(t, "alpha only", c.DeadlineMetadata(func(name string) bool { return name == "alpha.test" }),
			Deadlines{OpeningAt: at(10), OpeningUntil: at(30)})
		expect(t, "beta only", c.DeadlineMetadata(func(name string) bool { return name == "beta.test" }),
			Deadlines{OpeningAt: at(20), OpeningUntil: at(25)})
		expect(t, "equal TTLs", c.DeadlineMetadata(func(name string) bool { return name == "tie.test" }), Deadlines{})
	})

	t.Run("pending promotions", func(t *testing.T) {
		now := start
		c := New(func() time.Time { return now })
		seed(c, "alpha.test", 10, 30)
		seed(c, "beta.test", 20, 25)
		rejectAll := func(string) bool { return false }

		now = at(10).Add(-time.Nanosecond)
		expect(t, "before first expiry", c.DeadlineMetadata(nil), Deadlines{OpeningAt: at(10), OpeningUntil: at(25)})
		now = at(10)
		expect(t, "first promotion on the TTL boundary, even when filtered out",
			c.DeadlineMetadata(rejectAll), Deadlines{PromotionDeadline: at(30)})
		first := c.Projection(nil).Promotions

		now = at(20)
		expect(t, "later promotion has the earlier deadline",
			c.DeadlineMetadata(rejectAll), Deadlines{PromotionDeadline: at(25)})
		c.AcknowledgePromotions(first)
		now = at(25)
		expect(t, "unacknowledged deadline survives address expiry",
			c.DeadlineMetadata(rejectAll), Deadlines{PromotionDeadline: at(25)})
		c.AcknowledgePromotions(c.Projection(nil).Promotions)
		expect(t, "all promotions acknowledged", c.DeadlineMetadata(rejectAll), Deadlines{})
	})

	t.Run("concurrent observation", func(t *testing.T) {
		c := New(func() time.Time { return start })
		seed(c, "alpha.test", 10, 30)
		reply := answer("observed.test. 15 IN A 203.0.113.2")
		var worker sync.WaitGroup
		worker.Go(func() {
			for range 32 {
				c.ObserveAt("observed.test", reply, "observed", start)
			}
		})
		defer worker.Wait()
		for range 32 {
			expect(t, "concurrent observation without reserve", c.DeadlineMetadata(nil),
				Deadlines{OpeningAt: at(10), OpeningUntil: at(30)})
		}
	})
}

func TestPriorityCacheEvictionRegression(t *testing.T) {
	type entry struct {
		name       string
		age        time.Duration
		protection string
		promised   bool
	}
	now := time.Unix(1000, 0)
	for _, tt := range []struct {
		name          string
		fill          entry
		candidates    []entry
		evicted       string
		retainedProbe string
	}{
		{
			name: "unpromised unprotected, expiry and name tie",
			candidates: []entry{
				{"a-visible.test", 20 * time.Second, "visible", false},
				{"b-overflow.test", 20 * time.Second, "overflow", false},
				{"c-promised.test", 20 * time.Second, "", true},
				{"d-younger.test", time.Second, "", false},
				{"m-expired.test", 10 * time.Second, "expired", false},
				{"z-tied.test", 10 * time.Second, "", false},
			},
			evicted:       "m-expired.test",
			retainedProbe: "c-promised.test",
		},
		{
			name: "promised unprotected beats older unpromised protected",
			fill: entry{protection: "visible"},
			candidates: []entry{
				{"a-protected.test", 20 * time.Second, "visible", false},
				{"b-overflow.test", 20 * time.Second, "overflow", true},
				{"c-younger.test", time.Second, "", true},
				{"z-evict.test", 10 * time.Second, "", true},
			},
			evicted: "z-evict.test",
		},
		{
			name: "unpromised protected beats older promised protected",
			fill: entry{protection: "visible"},
			candidates: []entry{
				{"a-promised.test", 20 * time.Second, "visible", true},
				{"z-evict.test", 10 * time.Second, "visible", false},
			},
			evicted: "z-evict.test",
		},
		{
			name: "all promised and protected, age then name",
			fill: entry{protection: "visible", promised: true},
			candidates: []entry{
				{"a-younger.test", time.Second, "visible", true},
				{"m-evict.test", 10 * time.Second, "visible", true},
				{"z-tied.test", 10 * time.Second, "visible", true},
			},
			evicted: "m-evict.test",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := New(func() time.Time { return now })
			probes := make(map[string]Reservation)
			// Seed a cache whose in-flight lookups may have gained protection
			// after reserving a victim. The priority insert uses the public API.
			seed := func(e entry) {
				r := Record{Name: e.name, AttemptedAt: now.Add(-e.age)}
				deadline := now.Add(time.Minute)
				switch e.protection {
				case "visible":
					r.Addresses = []Address{{IP: "192.0.2.1", ExpiresAt: deadline, observedUntil: deadline}}
				case "overflow":
					for i := 1; i <= 32; i++ {
						r.Addresses = append(r.Addresses, Address{IP: fmt.Sprintf("192.0.2.%d", i), ExpiresAt: deadline})
					}
					r.overflow = []Address{{IP: "198.51.100.1", ExpiresAt: deadline, observedUntil: deadline}}
				case "expired":
					// The rendered address is still live from a service refresh,
					// but client protection ends exactly at now.
					r.Addresses = []Address{{IP: "192.0.2.2", ExpiresAt: deadline, observedUntil: now}}
				}
				c.records[e.name] = r
				if e.promised {
					p := c.newReservationLocked("probe-"+e.name, e.name)
					c.victims[e.name] = p.id
					probes[e.name] = Reservation{Name: p.name, id: p.id, victim: e.name}
				}
			}
			for i := range MaxRecords - len(tt.candidates) {
				filler := tt.fill
				filler.name = fmt.Sprintf("fill-%04d.test", i)
				seed(filler)
			}
			for _, e := range tt.candidates {
				seed(e)
			}

			capacity := make(chan bool, 1)
			go func() { capacity <- c.HasCapacity() }()
			c.SetErrorAt("insert.test", "synthetic failure", now)
			require.False(t, <-capacity, "priority replacement exposed a free slot")
			got := c.Snapshot([]string{"insert.test", tt.evicted})
			require.Len(t, got, 1, "priority insert must replace %q, got %v", tt.evicted, got)
			require.Equal(t, "insert.test", got[0].Name, "priority insert must replace %q, got %v", tt.evicted, got)
			require.Equal(t, "synthetic failure", got[0].Error, "priority insert must replace %q, got %v", tt.evicted, got)
			if res, ok := probes[tt.evicted]; ok {
				_, stored := c.CommitAttempt(res, nil, "late failure", now)
				require.False(t, stored, "probe for evicted %q still owned its promise", tt.evicted)
			}
			if tt.retainedProbe != "" {
				_, stored := c.CommitAttempt(probes[tt.retainedProbe], nil, "late failure", now)
				require.True(t, stored, "probe for retained %q lost its promise", tt.retainedProbe)
				got := c.Snapshot([]string{tt.retainedProbe, "probe-" + tt.retainedProbe})
				require.Len(t, got, 1, "retained probe must still replace %q, got %v", tt.retainedProbe, got)
				require.Equal(t, "probe-"+tt.retainedProbe, got[0].Name, "retained probe must still replace %q, got %v", tt.retainedProbe, got)
			}
			require.Equal(t, MaxRecords, c.Size(), "priority insert must stay bounded")
			require.True(t, c.Limited(), "priority insert must mark eviction")
		})
	}
}

func TestCachePutCapacityRegression(t *testing.T) {
	now := time.Unix(1000, 0)
	fill := func(n int) *Cache {
		c := New(func() time.Time { return now })
		for i := range n {
			c.SetErrorAt(fmt.Sprintf("fill-%04d.test", i), "previous failure", now)
		}
		return c
	}
	// Deliberately skip admission to exercise the defensive storage contract.
	// Ordinary callers have already made room when put is reached.
	put := func(c *Cache, name string) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.put(Record{Name: name, Error: "stored failure", AttemptedAt: now})
	}
	reserve := func(t *testing.T, c *Cache, name string, allowEviction bool) Reservation {
		t.Helper()
		res, ok := c.Reserve(name, allowEviction)
		require.True(t, ok, "could not reserve %q", name)
		require.True(t, res.TakesSlot(), "could not reserve %q", name)
		return res
	}
	stored := func(t *testing.T, c *Cache, name string) {
		t.Helper()
		got := c.Snapshot([]string{name})
		require.Len(t, got, 1, "put did not store %q: %v", name, got)
		require.Equal(t, "stored failure", got[0].Error, "put did not store %q: %v", name, got)
	}
	t.Run("spare capacity preserves promise", func(t *testing.T) {
		c := fill(MaxRecords - 2)
		res := reserve(t, c, "pending.test", false)
		put(c, "insert.test")
		stored(t, c, "insert.test")
		_, ok := c.CommitAttempt(res, nil, "late failure", now)
		require.True(t, ok, "put took a reserved slot despite spare capacity")
		require.Equal(t, MaxRecords, c.Size(), "spare capacity must not evict")
		require.False(t, c.Limited(), "spare capacity must not evict")
	})
	t.Run("last free promise is taken at capacity", func(t *testing.T) {
		c := fill(MaxRecords - 1)
		res := reserve(t, c, "pending.test", false)
		put(c, "insert.test")
		stored(t, c, "insert.test")
		_, ok := c.CommitAttempt(res, nil, "late failure", now)
		require.False(t, ok, "put left a promise for the now occupied final slot")
		require.Equal(t, MaxRecords, c.Size(), "revoking a slot must not evict")
		require.False(t, c.Limited(), "revoking a slot must not evict")
	})
	t.Run("only a new name displaces the oldest free promise", func(t *testing.T) {
		c := fill(MaxRecords - 2)
		first := reserve(t, c, "z-oldest-promise.test", false)
		second := reserve(t, c, "a-newest-promise.test", false)
		put(c, "fill-0000.test")
		stored(t, c, "fill-0000.test")
		put(c, "insert.test")
		stored(t, c, "insert.test")
		_, ok := c.CommitAttempt(first, nil, "late failure", now)
		require.False(t, ok, "put left the oldest free slot promised")
		_, ok = c.CommitAttempt(second, nil, "late failure", now)
		require.True(t, ok, "put revoked another promise while replacing an existing record")
		require.Equal(t, MaxRecords, c.Size(), "revoking a slot must not evict")
		require.False(t, c.Limited(), "revoking a slot must not evict")
	})
	t.Run("full cache replaces oldest record and revokes its probe", func(t *testing.T) {
		c := fill(MaxRecords - 2)
		c.SetErrorAt("y-old.test", "previous failure", now.Add(-time.Second))
		c.SetErrorAt("z-tied.test", "previous failure", now.Add(-time.Second))
		res := reserve(t, c, "pending.test", true)
		put(c, "fill-0000.test")
		stored(t, c, "fill-0000.test")
		require.Equal(t, MaxRecords, c.Size(), "updating at capacity must not evict")
		require.False(t, c.Limited(), "updating at capacity must not evict")
		put(c, "insert.test")
		stored(t, c, "insert.test")
		got := c.Snapshot([]string{"y-old.test", "z-tied.test"})
		require.Len(t, got, 1, "expected earlier name on oldest attempt tie to be evicted, got %v", got)
		require.Equal(t, "z-tied.test", got[0].Name, "expected earlier name on oldest attempt tie to be evicted, got %v", got)
		_, ok := c.CommitAttempt(res, nil, "late failure", now)
		require.False(t, ok, "probe committed after its promised record was evicted")
		require.Equal(t, MaxRecords, c.Size(), "full insert must stay bounded")
		require.True(t, c.Limited(), "full insert must mark eviction")
	})
}

func TestFreeReservationRetention(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	c.SetErrorAt("victim.test", "old failure", now.Add(-time.Second))
	for i := range MaxRecords - 1 {
		c.SetErrorAt(fmt.Sprintf("fill-%04d.test", i), "previous failure", now)
	}
	reserve := func(name string, mayEvict bool) Reservation {
		t.Helper()
		res, ok := c.Reserve(name, mayEvict)
		require.True(t, ok, "failed to reserve %q", name)
		require.True(t, res.TakesSlot(), "failed to reserve %q", name)
		return res
	}
	backed := reserve("backed.test", true)
	// With only a victim-backed promise, there is no free slot to revoke.
	c.mu.Lock()
	dropped := c.dropOldestFreeLocked()
	c.mu.Unlock()
	require.False(t, dropped, "drop reported a free slot when only a victim-backed promise existed")

	c.Retain(func(name string, _ time.Time, _ bool) bool {
		return name != "fill-0000.test" && name != "fill-0001.test"
	})
	first := reserve("z-oldest-free.test", false)
	second := reserve("a-newest-free.test", false)
	c.SetErrorAt("priority.test", "priority failure", now)
	_, stored := c.CommitAttempt(first, nil, "late failure", now)
	require.False(t, stored, "oldest free promise accepted a late result after priority admission")
	_, stored = c.CommitAttempt(second, nil, "late failure", now)
	require.True(t, stored, "newer free promise did not retain its slot")
	require.Len(t, c.Snapshot([]string{"victim.test", "priority.test"}), 2, "priority admission displaced an existing record")
	require.False(t, c.Limited(), "priority admission displaced an existing record")

	_, stored = c.CommitAttempt(backed, nil, "late failure", now)
	require.True(t, stored, "earlier victim-backed promise was revoked instead of the oldest free one")
	got := c.Snapshot([]string{"victim.test", "backed.test", "fill-0002.test"})
	require.Len(t, got, 2, "backed commit did not replace only its victim: snapshot=%v", got)
	require.Equal(t, "backed.test", got[0].Name, "backed commit did not replace only its victim: snapshot=%v", got)
	require.Equal(t, "fill-0002.test", got[1].Name, "backed commit did not replace only its victim: snapshot=%v", got)
	require.Equal(t, MaxRecords, c.Size(), "backed commit size")
	require.True(t, c.Limited(), "backed commit limited")
}

func TestPrunePreservesRouteOrderAndClientHorizon(t *testing.T) {
	const name = "prune.test"
	start := time.Unix(1000, 0).UTC()
	at := func(seconds time.Duration) time.Time { return start.Add(seconds * time.Second) }
	now := start
	c := New(func() time.Time { return now })
	var initial []string
	var lines []string
	for i := 100; i < 132; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		initial = append(initial, ip)
		ttl := 16
		switch i {
		case 100, 101:
			ttl = 4
		case 102:
			ttl = 10
		}
		lines = append(lines, fmt.Sprintf("%s. %d IN A %s", name, ttl, ip))
	}
	c.Observe(name, answer(lines...), "observed")
	now = at(1)
	c.Observe(name, answer("prune.test. 20 IN A 203.0.113.9", "prune.test. 3 IN A 192.0.2.3"), "observed")
	now = at(2)
	c.Observe(name, answer(
		"prune.test. 40 IN A 203.0.113.9", // Refresh the route, not the client horizon.
		"prune.test. 11 IN A 192.0.2.8",
		"prune.test. 9 IN A 192.0.2.4", // Shorter, but behind .8 in the reserve.
		"prune.test. 2 IN A 192.0.2.7",
	), "resolved")

	check := func(wantIPs []string, revision, promotions uint64, deadline time.Time) Record {
		t.Helper()
		view := c.Projection(nil)
		require.Len(t, view.Records, 1, "at %v projection = %+v", now.Sub(start), view)
		require.Equal(t, name, view.Records[0].Name, "at %v projection = %+v", now.Sub(start), view)
		require.Equal(t, revision, view.Revision, "at %v projection revision", now.Sub(start))
		require.Equal(t, promotions, view.Promotions, "at %v projection promotions", now.Sub(start))
		require.True(t, view.PromotionDeadline.Equal(deadline), "at %v projection until %v, want %v", now.Sub(start), view.PromotionDeadline, deadline)
		r := view.Records[0]
		ips := make([]string, 0, len(r.Addresses))
		for _, address := range r.Addresses {
			ips = append(ips, address.IP)
		}
		require.Equal(t, wantIPs, ips, "at %v routes", now.Sub(start))
		return r
	}

	now = at(4).Add(-time.Nanosecond)
	check(initial, 1, 0, time.Time{})
	now = at(4)
	// Both equal-expiry reserve entries are ineligible. Reserve order chooses
	// .9 and .8 for two openings; visible output is sorted, not reserve-ordered.
	first := slices.Concat([]string{"192.0.2.8"}, initial[2:], []string{"203.0.113.9"})
	check(first, 2, 1, at(13))
	check(first, 2, 1, at(13)) // Another read cannot re-promote or consume the deadline.
	now = at(10)
	second := slices.Concat([]string{"192.0.2.4", "192.0.2.8"}, initial[3:], []string{"203.0.113.9"})
	check(second, 3, 2, at(11))
	c.AcknowledgePromotions(2)

	// The promoted client route remains a client route until its original
	// horizon even though the resolved answer extended its rendered TTL.
	keepClient := func(_ string, _ time.Time, liveClient bool) bool { return liveClient }
	now = at(21).Add(-time.Nanosecond)
	c.Retain(keepClient)
	last := []string{"203.0.113.9"}
	check(last, 4, 2, time.Time{})
	now = at(21)
	r := check(last, 4, 2, time.Time{})
	require.True(t, r.Addresses[0].ExpiresAt.Equal(at(42)), "rendered route expiry = %v; want %v", r.Addresses[0].ExpiresAt, at(42))
	c.Retain(keepClient)
	view := c.Projection(nil)
	require.Empty(t, view.Records, "expired client horizon did not release ownership: %+v", view)
	require.Equal(t, uint64(5), view.Revision, "expired client horizon did not release ownership: %+v", view)
	require.Equal(t, uint64(2), view.Promotions, "expired client horizon did not release ownership: %+v", view)
	require.True(t, view.PromotionDeadline.IsZero(), "expired client horizon did not release ownership: %+v", view)
}

func TestRouteAddressProjectionRegression(t *testing.T) {
	received := time.Unix(70000, 0).UTC()
	const query = "  ROOT.Test. \t"
	ip := netip.MustParseAddr
	check := func(t *testing.T, m *dns.Msg, elapsed time.Duration, want []netip.Addr, wantCacheable, wantOverLimit bool) {
		t.Helper()
		got, cacheable, overLimit := RouteAddresses(query, m, received, received.Add(elapsed))
		assert.Equal(t, want, got, "route addresses")
		assert.Equal(t, wantCacheable, cacheable, "cacheable")
		assert.Equal(t, wantOverLimit, overLimit, "over limit")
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

func TestScheduledAttemptOutcomeRegression(t *testing.T) {
	const name = "scheduled.test"
	at := time.Unix(1000, 0)
	now := at.Add(3 * time.Second)
	expires := time.Unix(1007, 0)
	positive := answer("scheduled.test. 7 IN A 192.0.2.4")
	cyclic := answer("scheduled.test. 30 IN CNAME scheduled.test.")
	nxdomain := &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}}
	unknown := &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: 255}}
	for _, tt := range []struct {
		name        string
		msg         *dns.Msg
		errText     string
		wantError   string
		wantSource  string
		wantChecked time.Time
		wantPub     Publication
	}{
		{
			name: "success_ignores_diagnostic", msg: positive, errText: "old diagnostic",
			wantSource: "resolved", wantChecked: at, wantPub: Publication{Revision: 1, Deadline: expires},
		},
		{name: "empty_success", msg: answer(), wantSource: "resolved", wantChecked: at},
		{name: "cyclic_answer", msg: cyclic, wantError: "CNAME chain is cyclic"},
		{name: "rcode_fallback", msg: nxdomain, wantError: "NXDOMAIN"},
		{name: "explicit_failure", msg: nxdomain, errText: "lookup refused", wantError: "lookup refused"},
		{name: "transport_failure", errText: "lookup timed out", wantError: "lookup timed out"},
		{name: "nil_without_diagnostic", wantSource: "resolved"},
		{name: "unknown_rcode", msg: unknown, wantSource: "resolved"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := New(func() time.Time { return now })
			res, ok := c.Reserve(name, false)
			require.True(t, ok, "new name did not receive a free-slot promise")
			require.True(t, res.TakesSlot(), "new name did not receive a free-slot promise")
			pub, stored := c.CommitAttempt(res, tt.msg, tt.errText, at)
			require.True(t, stored, "commit = %+v, %v", pub, stored)
			require.Equal(t, tt.wantPub, pub, "commit publication")
			records, revision := c.SnapshotWithRevision(nil)
			require.Len(t, records, 1, "snapshot = %+v, revision %d", records, revision)
			require.Equal(t, tt.wantPub.Revision, revision, "snapshot revision")
			r := records[0]
			require.Equal(t, name, r.Name, "attempt metadata = %+v", r)
			require.Equal(t, tt.wantError, r.Error, "attempt metadata = %+v", r)
			require.Equal(t, tt.wantSource, r.Source, "attempt metadata = %+v", r)
			require.True(t, r.AttemptedAt.Equal(at), "attempt metadata = %+v, want attempted %v", r, at)
			require.True(t, r.CheckedAt.Equal(tt.wantChecked), "attempt metadata = %+v, want checked %v", r, tt.wantChecked)
			require.True(t, r.ObservedAt.IsZero(), "attempt metadata = %+v, want no observation", r)
			wantAddress := !tt.wantPub.Deadline.IsZero()
			require.Equal(t, wantAddress, r.HadAddresses, "HadAddresses")
			if wantAddress {
				require.Len(t, r.Addresses, 1, "visible addresses = %+v", r.Addresses)
				require.Equal(t, "192.0.2.4", r.Addresses[0].IP, "visible addresses = %+v", r.Addresses)
				require.True(t, r.Addresses[0].ExpiresAt.Equal(expires), "visible addresses = %+v; want expiry %v", r.Addresses, expires)
			} else {
				require.Empty(t, r.Addresses, "non-address outcome published %+v", r.Addresses)
			}
		})
	}

	t.Run("empty_reservation", func(t *testing.T) {
		c := New(func() time.Time { return now })
		c.Observe("known.test", answer("known.test. 60 IN A 192.0.2.10"), "observed")
		pub, stored := c.CommitAttempt(Reservation{}, positive, "", at)
		require.False(t, stored, "empty reservation = %+v, %v; want refusal", pub, stored)
		require.Equal(t, Publication{}, pub, "empty reservation = %+v, %v; want zero publication", pub, stored)
		records, revision := c.SnapshotWithRevision(nil)
		require.Len(t, records, 1, "empty reservation changed snapshot to %+v, revision %d", records, revision)
		require.Equal(t, "known.test", records[0].Name, "empty reservation changed snapshot to %+v", records)
		require.Equal(t, uint64(1), revision, "empty reservation changed revision")
	})

	t.Run("stale_reservation", func(t *testing.T) {
		c := New(func() time.Time { return now })
		c.Observe("known.test", answer("known.test. 60 IN A 192.0.2.10"), "observed")
		old, ok := c.Reserve(name, false)
		require.True(t, ok, "initial slot promise missing")
		c.Release(old)
		current, ok := c.Reserve(name, false)
		require.True(t, ok, "replacement slot promise missing")
		pub, stored := c.CommitAttempt(old, positive, "", at)
		require.False(t, stored, "stale commit = %+v, %v; want refusal", pub, stored)
		require.Equal(t, Publication{Revision: 1}, pub, "stale commit = %+v, %v; want current revision", pub, stored)
		require.Equal(t, 1, c.Size(), "stale result changed cache size")
		pub, stored = c.CommitAttempt(current, positive, "", at)
		require.True(t, stored, "replacement commit = %+v, %v", pub, stored)
		require.Equal(t, Publication{Revision: 2, Deadline: expires}, pub, "replacement commit")
	})

	t.Run("concurrent_observation", func(t *testing.T) {
		c := New(func() time.Time { return now })
		res, ok := c.Reserve(name, false)
		require.True(t, ok, "slot promise missing")
		observed := answer("scheduled.test. 30 IN A 192.0.2.8")
		start := make(chan struct{})
		done := make(chan struct{}, 2)
		var pub Publication
		var stored bool
		go func() {
			<-start
			pub, stored = c.CommitAttempt(res, positive, "", at)
			done <- struct{}{}
		}()
		go func() {
			<-start
			c.ObserveAt(name, observed, "observed", at.Add(-time.Second))
			done <- struct{}{}
		}()
		close(start)
		timeout := time.NewTimer(5 * time.Second)
		defer timeout.Stop()
		for range 2 {
			select {
			case <-done:
			case <-timeout.C:
				require.FailNow(t, "commit and observation did not finish")
			}
		}
		require.True(t, stored, "concurrent commit = %+v, %v", pub, stored)
		require.Contains(t, []uint64{1, 2}, pub.Revision, "concurrent commit = %+v, %v", pub, stored)
		require.True(t, pub.Deadline.Equal(expires), "concurrent commit = %+v, %v; want deadline %v", pub, stored, expires)
		records, revision := c.SnapshotWithRevision(nil)
		require.Len(t, records, 1, "snapshot = %+v, revision %d", records, revision)
		require.Equal(t, uint64(2), revision, "snapshot = %+v, revision %d", records, revision)
		r := records[0]
		seenUntil, seen := addressExpiry(r, "192.0.2.8")
		resolvedUntil, resolved := addressExpiry(r, "192.0.2.4")
		require.Len(t, r.Addresses, 2, "concurrent results did not preserve both lifetimes: %+v", r)
		require.True(t, seen, "concurrent results lost observed IP: %+v", r)
		require.True(t, seenUntil.Equal(time.Unix(1029, 0)), "concurrent results changed observed expiry: %+v", r)
		require.True(t, resolved, "concurrent results lost resolved IP: %+v", r)
		require.True(t, resolvedUntil.Equal(expires), "concurrent results changed resolved expiry: %+v", r)
		require.True(t, r.ObservedAt.Equal(at.Add(-time.Second)), "concurrent results lost ObservedAt: %+v", r)
	})
}
