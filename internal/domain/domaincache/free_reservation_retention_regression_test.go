package domaincache

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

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
