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
	if len(p.Entries) != 3 {
		t.Fatalf("retained %d entries, want 3 (budget=%d, rowCost=%d)", len(p.Entries), budget, rowCost)
	}
	if p.Entries[0].ID != 6 || p.Entries[1].ID != 5 || p.Entries[2].ID != 4 {
		t.Fatalf("retained IDs = [%d, %d, %d], want [6, 5, 4]", p.Entries[0].ID, p.Entries[1].ID, p.Entries[2].ID)
	}

	j.mu.Lock()
	defer j.mu.Unlock()
	if j.ringBytes > budget || j.ringBytes != rowCost*3 {
		t.Errorf("ringBytes = %d, want %d (budget=%d)", j.ringBytes, rowCost*3, budget)
	}
	backing := j.ring[:cap(j.ring)]
	for i := len(j.ring); i < len(backing); i++ {
		if backing[i] != (Entry{}) {
			t.Errorf("evicted ring slot %d was not cleared: %+v", i, backing[i])
		}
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
	if len(p.Entries) != 2 {
		t.Fatalf("restored %d entries in memory, want 2", len(p.Entries))
	}
	if p.Entries[0].ID != 6 || p.Entries[1].ID != 5 {
		t.Fatalf("restored IDs = [%d, %d], want [6, 5]", p.Entries[0].ID, p.Entries[1].ID)
	}
	if r.ringBytes > budget {
		t.Errorf("restored ringBytes = %d, exceeds budget %d", r.ringBytes, budget)
	}
	backing := r.ring[:cap(r.ring)]
	for i := len(r.ring); i < len(backing); i++ {
		if backing[i] != (Entry{}) {
			t.Errorf("evicted restored slot %d was not cleared: %+v", i, backing[i])
		}
	}

	next := r.Add(Entry{Host: "after.example"})
	if next.ID != 7 {
		t.Errorf("next ID after restore = %d, want 7", next.ID)
	}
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

	if oversized.ID != 3 || e4.ID != 4 {
		t.Fatalf("IDs = (%d, %d, %d, %d), want (1, 2, 3, 4)", e1.ID, e2.ID, oversized.ID, e4.ID)
	}
	p := j.Find(Query{Limit: 100}, nil)
	if len(p.Entries) != 3 {
		t.Fatalf("retained %d entries, want 3 eligible rows", len(p.Entries))
	}
	if p.Entries[0].ID != 4 || p.Entries[1].ID != 2 || p.Entries[2].ID != 1 {
		t.Fatalf("retained IDs = [%d, %d, %d], want [4, 2, 1]", p.Entries[0].ID, p.Entries[1].ID, p.Entries[2].ID)
	}
	if j.ringBytes > budget {
		t.Errorf("ringBytes = %d, exceeds budget %d", j.ringBytes, budget)
	}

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
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	restored := New(Options{File: path, Memory: 100, MemoryBytes: budget, MaxBytes: 1 << 20})
	defer restored.Close()

	rp := restored.Find(Query{Limit: 100}, nil)
	if len(rp.Entries) != 2 || rp.Entries[0].ID != 3 || rp.Entries[1].ID != 1 {
		t.Fatalf("restored entries = %+v, want IDs [3, 1]", rp.Entries)
	}
	if restored.ringBytes > budget {
		t.Errorf("restored ringBytes = %d, exceeds budget %d", restored.ringBytes, budget)
	}
	after := restored.Add(Entry{Message: "ok"})
	if after.ID != 4 {
		t.Errorf("next ID after oversized restore = %d, want 4", after.ID)
	}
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

	if got := len(j.Find(Query{Limit: 100}, nil).Entries); got != 2 {
		t.Fatalf("in-memory Find returned %d entries, want 2", got)
	}
	var exported int
	if err := j.Visit(func(Entry) error {
		exported++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if exported != 5 {
		t.Errorf("disk-backed Visit emitted %d entries, want all 5 persisted rows", exported)
	}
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
	if len(p.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(p.Entries))
	}
	if p.Entries[0].Host != stats.InvalidHost {
		t.Errorf("entry Host = %q, want %q", p.Entries[0].Host, stats.InvalidHost)
	}
	if p.Entries[0].IP != "198.51.100.10" {
		t.Errorf("entry IP = %q, want 198.51.100.10", p.Entries[0].IP)
	}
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
		t.Fatalf("over-budget entry was delivered to subscriber: id=%d len=%d", got.ID, len(got.Message))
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
		t.Fatal("journal Add blocked on stalled subscriber")
	}

	j.mu.Lock()
	var sub *subscriber
	for s := range j.subs {
		sub = s
	}
	j.mu.Unlock()
	if sub == nil {
		t.Fatal("subscriber not registered")
	}

	sub.mu.Lock()
	queuedBytes := sub.queuedBytes
	queuedCount := sub.queuedCount
	sub.mu.Unlock()
	if queuedBytes > budget {
		t.Fatalf("stalled subscriber queuedBytes = %d, exceeds budget %d", queuedBytes, budget)
	}
	if queuedCount != 3 {
		t.Fatalf("stalled subscriber queuedCount = %d, want 3 (budget=%d, rowCost=%d)", queuedCount, budget, rowCost)
	}

	// Drain the queued entries and verify none of them is the oversized entry.
	var received []uint64
	for range 3 {
		select {
		case got := <-ch:
			if got.ID == oversized.ID {
				t.Fatalf("received oversized entry ID %d", got.ID)
			}
			received = append(received, got.ID)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out draining subscriber after %d entries", len(received))
		}
	}
	select {
	case extra := <-ch:
		t.Fatalf("unexpected extra queued entry after byte cap: id=%d", extra.ID)
	default:
	}

	// After draining, queued bytes are reclaimed and fresh entries are delivered.
	fresh := j.Add(Entry{Message: "recovered"})
	select {
	case got := <-ch:
		if got.ID != fresh.ID || got.Message != "recovered" {
			t.Fatalf("after drain received %+v, want ID=%d Message=recovered", got, fresh.ID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("subscriber did not receive fresh entry after draining")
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

	if first.ID != 1 || oversized.ID != 2 || second.ID != 3 {
		t.Fatalf("IDs = (%d, %d, %d), want (1, 2, 3)", first.ID, oversized.ID, second.ID)
	}
	if second.Count != 0 {
		t.Fatalf("second entry Count = %d, want 0 (must not merge into first entry)", second.Count)
	}

	p := j.Find(Query{Limit: 10}, nil)
	if len(p.Entries) != 2 {
		t.Fatalf("retained %d entries, want 2: %+v", len(p.Entries), p.Entries)
	}
	if p.Entries[0].ID != 3 || p.Entries[0].Count != 0 {
		t.Fatalf("newest entry = %+v, want ID=3 Count=0", p.Entries[0])
	}
	if p.Entries[1].ID != 1 || p.Entries[1].Count != 0 {
		t.Fatalf("oldest entry = %+v, want ID=1 Count=0", p.Entries[1])
	}

	// A genuine consecutive repeat after the second A still deduplicates into ID 3.
	third := j.Add(Entry{Time: base.Add(3 * time.Second), Level: "WARN", Source: "keenproxy", Message: "repeat-me"})
	if third.ID != 3 || third.Count != 2 {
		t.Fatalf("consecutive repeat = %+v, want ID=3 Count=2", third)
	}
}
