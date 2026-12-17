package domaincache

import (
	"fmt"
	"testing"
	"time"
)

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
	if !ok || len(before.Addresses) != maxAddresses || !before.OpeningAt.Equal(start.Add(2*time.Second)) {
		t.Fatal("fixture did not fill the visible slots and reserve a longer-lived client address")
	}
	if _, visible := addressExpiry(before, reserveIP); visible {
		t.Fatal("reserve address was visible before the slots expired")
	}

	// The visible client horizons expire before any pruning read promotes the
	// longer-lived observation. The protected name is older than every filler.
	now = start.Add(2 * time.Second)
	fillResolved(c, MaxRecords-1)
	res, ok := c.Reserve(probe, true)
	if !ok || !res.TakesSlot() {
		t.Fatal("full cache refused the probe despite eligible alternatives")
	}
	if _, stored := c.CommitAttempt(res, nil, "synthetic failure", now); !stored {
		t.Fatal("admitted attempt did not commit")
	}
	records := c.Snapshot([]string{protected, probe, "n00000.test"})
	protectedRecord, ok := recordNamed(records, protected)
	if !ok {
		t.Fatalf("overflow-only protected name %q was evicted", protected)
	}
	if expiry, visible := addressExpiry(protectedRecord, reserveIP); !visible || !expiry.Equal(start.Add(61*time.Second)) {
		t.Fatalf("surviving reserve address: visible=%v, expiry=%v; want original expiry %v", visible, expiry, start.Add(61*time.Second))
	}
	stored, ok := recordNamed(records, probe)
	if !ok || stored.Error != "synthetic failure" || c.Size() != MaxRecords {
		t.Fatalf("probe result or bounded size changed: result=%+v, size=%d", stored, c.Size())
	}
	if _, ok := recordNamed(records, "n00000.test"); ok {
		t.Fatal("first eligible tied record was not evicted")
	}
}
