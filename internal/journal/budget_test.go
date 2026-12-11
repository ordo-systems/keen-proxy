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

	"github.com/ordo-systems/keen-proxy/internal/stats"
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
