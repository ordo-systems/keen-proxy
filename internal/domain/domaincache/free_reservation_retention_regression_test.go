package domaincache

import (
	"fmt"
	"testing"
	"time"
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
		if !ok || !res.TakesSlot() {
			t.Fatalf("failed to reserve %q", name)
		}
		return res
	}
	backed := reserve("backed.test", true)
	// With only a victim-backed promise, there is no free slot to revoke.
	c.mu.Lock()
	dropped := c.dropOldestFreeLocked()
	c.mu.Unlock()
	if dropped {
		t.Fatal("drop reported a free slot when only a victim-backed promise existed")
	}

	c.Retain(func(name string, _ time.Time, _ bool) bool {
		return name != "fill-0000.test" && name != "fill-0001.test"
	})
	first := reserve("z-oldest-free.test", false)
	second := reserve("a-newest-free.test", false)
	c.SetErrorAt("priority.test", "priority failure", now)
	if _, stored := c.CommitAttempt(first, nil, "late failure", now); stored {
		t.Fatal("oldest free promise accepted a late result after priority admission")
	}
	if _, stored := c.CommitAttempt(second, nil, "late failure", now); !stored {
		t.Fatal("newer free promise did not retain its slot")
	}
	if got := c.Snapshot([]string{"victim.test", "priority.test"}); len(got) != 2 || c.Limited() {
		t.Fatalf("priority admission displaced an existing record, snapshot=%v limited=%t", got, c.Limited())
	}

	if _, stored := c.CommitAttempt(backed, nil, "late failure", now); !stored {
		t.Fatal("earlier victim-backed promise was revoked instead of the oldest free one")
	}
	got := c.Snapshot([]string{"victim.test", "backed.test", "fill-0002.test"})
	if len(got) != 2 || got[0].Name != "backed.test" || got[1].Name != "fill-0002.test" ||
		c.Size() != MaxRecords || !c.Limited() {
		t.Fatalf("backed commit did not replace only its victim: snapshot=%v size=%d limited=%t", got, c.Size(), c.Limited())
	}
}
