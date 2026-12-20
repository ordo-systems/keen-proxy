package domaincache

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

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
