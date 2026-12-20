package domaincache

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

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
