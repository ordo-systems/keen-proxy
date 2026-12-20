package domaincache

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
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
