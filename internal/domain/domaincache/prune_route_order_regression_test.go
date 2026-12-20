package domaincache

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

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
