package journal

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
)

func TestMemoryByteBudgetEvictsOldestAndClearsSlots(t *testing.T) {
	sample := Entry{
		Host:    "example.com",
		Message: strings.Repeat("m", 200),
		Firewall: &FirewallEvent{
			Trigger: "periodic",
			Outcome: "repaired",
		},
	}
	rowCost := entryBytes(&sample)
	budget := rowCost * 3

	j := New(Options{Memory: 100, MemoryBytes: budget})
	for i := 0; i < 6; i++ {
		j.Add(Entry{
			Host:    "example.com",
			Message: strings.Repeat("m", 200),
			Firewall: &FirewallEvent{
				Trigger: "periodic",
				Outcome: "repaired",
			},
		})
	}

	p := j.Find(Query{Limit: 100}, nil)
	require.Len(t, p.Entries, 3, "budget=%d, rowCost=%d", budget, rowCost)
	require.Equal(t, []uint64{6, 5, 4}, []uint64{p.Entries[0].ID, p.Entries[1].ID, p.Entries[2].ID})

	j.mu.Lock()
	defer j.mu.Unlock()
	assert.LessOrEqual(t, j.ringBytes, budget)
	assert.Equal(t, rowCost*3, j.ringBytes)
	backing := j.ring[:cap(j.ring)]
	for i := len(j.ring); i < len(backing); i++ {
		assert.Equal(t, Entry{}, backing[i], "evicted ring slot %d was not cleared", i)
	}
}

func TestMemoryByteBudgetAppliesOnRestoreFromDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.jsonl")
	sample := Entry{Host: "example.com", Message: strings.Repeat("r", 256)}
	rowCost := entryBytes(&sample)
	budget := rowCost * 2

	// Persist 6 rows to disk with a large disk limit and normal memory budget.
	w := New(Options{File: path, Memory: 100, MaxBytes: 1 << 20})
	for i := 0; i < 6; i++ {
		w.Add(Entry{Host: "example.com", Message: strings.Repeat("r", 256)})
	}
	w.Close()

	// Reopen with a tight in-memory byte budget.
	r := New(Options{File: path, Memory: 100, MemoryBytes: budget, MaxBytes: 1 << 20})
	defer r.Close()

	p := r.Find(Query{Limit: 100}, nil)
	require.Len(t, p.Entries, 2)
	require.Equal(t, []uint64{6, 5}, []uint64{p.Entries[0].ID, p.Entries[1].ID})
	assert.LessOrEqual(t, r.ringBytes, budget, "restored ringBytes exceeds budget")
	backing := r.ring[:cap(r.ring)]
	for i := len(r.ring); i < len(backing); i++ {
		assert.Equal(t, Entry{}, backing[i], "evicted restored slot %d was not cleared", i)
	}

	next := r.Add(Entry{Host: "after.example"})
	assert.Equal(t, uint64(7), next.ID)
}

func TestMemoryByteBudgetHandlesRowExceedingBudget(t *testing.T) {
	small := Entry{Message: "ok"}
	smallCost := entryBytes(&small)
	budget := smallCost * 3

	j := New(Options{Memory: 100, MemoryBytes: budget})
	e1 := j.Add(Entry{Message: "ok"})
	e2 := j.Add(Entry{Message: "ok"})
	oversized := j.Add(Entry{Message: strings.Repeat("x", 16<<10)})
	e4 := j.Add(Entry{Message: "ok"})

	require.Equal(t, []uint64{1, 2, 3, 4}, []uint64{e1.ID, e2.ID, oversized.ID, e4.ID})
	p := j.Find(Query{Limit: 100}, nil)
	require.Len(t, p.Entries, 3, "retained eligible rows")
	require.Equal(t, []uint64{4, 2, 1}, []uint64{p.Entries[0].ID, p.Entries[1].ID, p.Entries[2].ID})
	assert.LessOrEqual(t, j.ringBytes, budget)

	// Verify restore from disk also skips a single row larger than MemoryBytes
	// without losing surrounding eligible rows or breaking ID continuity.
	path := filepath.Join(t.TempDir(), "restore.jsonl")
	var buf bytes.Buffer
	now := time.Now().UTC()
	for _, e := range []Entry{
		{ID: 1, Time: now, Message: "ok"},
		{ID: 2, Time: now, Message: strings.Repeat("z", 16<<10)},
		{ID: 3, Time: now, Message: "ok"},
	} {
		raw, err := json.Marshal(e)
		require.NoError(t, err)
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))
	restored := New(Options{File: path, Memory: 100, MemoryBytes: budget, MaxBytes: 1 << 20})
	defer restored.Close()

	rp := restored.Find(Query{Limit: 100}, nil)
	require.Len(t, rp.Entries, 2)
	require.Equal(t, []uint64{3, 1}, []uint64{rp.Entries[0].ID, rp.Entries[1].ID})
	assert.LessOrEqual(t, restored.ringBytes, budget)
	after := restored.Add(Entry{Message: "ok"})
	assert.Equal(t, uint64(4), after.ID)
}

func TestMemoryByteBudgetSeparateFromDiskMaxBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "separate.jsonl")
	sample := Entry{Host: "example.com", Message: strings.Repeat("d", 200)}
	budget := entryBytes(&sample) * 2

	j := New(Options{File: path, Memory: 100, MemoryBytes: budget, MaxBytes: 1 << 20})
	defer j.Close()
	for i := 0; i < 5; i++ {
		j.Add(Entry{Host: "example.com", Message: strings.Repeat("d", 200)})
	}

	require.Len(t, j.Find(Query{Limit: 100}, nil).Entries, 2)
	var exported int
	require.NoError(t, j.Visit(func(Entry) error {
		exported++
		return nil
	}))
	assert.Equal(t, 5, exported, "disk-backed Visit should emit all 5 persisted rows")
}

func TestRouteJournalCollapsesOversizedHostViaHostOf(t *testing.T) {
	j := New(Options{Memory: 100})
	longHost := strings.Repeat("a", 16<<10) + ".example"
	meta := adapter.InboundContext{
		Domain:      longHost,
		Destination: M.SocksaddrFrom(netip.MustParseAddr("198.51.100.10"), 443),
	}
	j.Add(Entry{
		Host: stats.HostOf(meta),
		IP:   meta.Destination.Addr.Unmap().String(),
	})

	p := j.Find(Query{Limit: 10}, nil)
	require.Len(t, p.Entries, 1)
	assert.Equal(t, stats.InvalidHost, p.Entries[0].Host)
	assert.Equal(t, "198.51.100.10", p.Entries[0].IP)
}

func TestStalledSubscriberBoundedByMemoryBytes(t *testing.T) {
	sample := Entry{Message: strings.Repeat("s", 1024)}
	rowCost := entryBytes(&sample)
	budget := rowCost * 3

	j := New(Options{Memory: 100, MemoryBytes: budget})
	ch, cancel := j.Subscribe()
	defer cancel()

	// Publish an over-budget entry first: it must never enter the subscriber queue.
	oversized := j.Add(Entry{Message: strings.Repeat("x", int(budget)+1024)})
	select {
	case got := <-ch:
		require.Failf(t, "unexpected delivery", "over-budget entry was delivered to subscriber: id=%d len=%d", got.ID, len(got.Message))
	default:
	}

	// Flood 20 large eligible entries while the subscriber is stalled.
	// Producers must never block, and retained subscriber bytes must stay within budget.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20 {
			j.Add(Entry{Message: strings.Repeat("s", 1024)})
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		require.Fail(t, "journal Add blocked on stalled subscriber")
	}

	j.mu.Lock()
	var sub *subscriber
	for s := range j.subs {
		sub = s
	}
	j.mu.Unlock()
	require.NotNil(t, sub, "subscriber not registered")

	sub.mu.Lock()
	queuedBytes := sub.queuedBytes
	queuedCount := sub.queuedCount
	sub.mu.Unlock()
	require.LessOrEqual(t, queuedBytes, budget, "stalled subscriber queuedBytes exceeds budget")
	require.Equal(t, 3, queuedCount, "budget=%d, rowCost=%d", budget, rowCost)

	// Drain the queued entries and verify none of them is the oversized entry.
	var received []uint64
	for range 3 {
		select {
		case got := <-ch:
			require.NotEqual(t, oversized.ID, got.ID, "received oversized entry")
			received = append(received, got.ID)
		case <-time.After(2 * time.Second):
			require.Failf(t, "timeout", "timed out draining subscriber after %d entries", len(received))
		}
	}
	select {
	case extra := <-ch:
		require.Failf(t, "unexpected entry", "unexpected extra queued entry after byte cap: id=%d", extra.ID)
	default:
	}

	// After draining, queued bytes are reclaimed and fresh entries are delivered.
	fresh := j.Add(Entry{Message: "recovered"})
	select {
	case got := <-ch:
		require.Equal(t, fresh.ID, got.ID)
		require.Equal(t, "recovered", got.Message)
	case <-time.After(2 * time.Second):
		require.Fail(t, "subscriber did not receive fresh entry after draining")
	}
}

func TestDedupDoesNotMergeAcrossSkippedOverBudgetEntry(t *testing.T) {
	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	small := Entry{Time: base, Level: "WARN", Source: "keenproxy", Message: "repeat-me"}
	budget := entryBytes(&small) * 4

	j := New(Options{Memory: 100, MemoryBytes: budget, Dedup: true})

	first := j.Add(Entry{Time: base, Level: "WARN", Source: "keenproxy", Message: "repeat-me"})
	oversized := j.Add(Entry{Time: base.Add(time.Second), Level: "WARN", Source: "keenproxy", Message: strings.Repeat("b", int(budget)+1024)})
	second := j.Add(Entry{Time: base.Add(2 * time.Second), Level: "WARN", Source: "keenproxy", Message: "repeat-me"})

	require.Equal(t, []uint64{1, 2, 3}, []uint64{first.ID, oversized.ID, second.ID})
	require.Equal(t, 0, second.Count, "must not merge into first entry")

	p := j.Find(Query{Limit: 10}, nil)
	require.Len(t, p.Entries, 2)
	require.Equal(t, uint64(3), p.Entries[0].ID)
	require.Equal(t, 0, p.Entries[0].Count)
	require.Equal(t, uint64(1), p.Entries[1].ID)
	require.Equal(t, 0, p.Entries[1].Count)

	// A genuine consecutive repeat after the second A still deduplicates into ID 3.
	third := j.Add(Entry{Time: base.Add(3 * time.Second), Level: "WARN", Source: "keenproxy", Message: "repeat-me"})
	require.Equal(t, uint64(3), third.ID)
	require.Equal(t, 2, third.Count)
}
