package journal

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConnectionErrorDoesNotChangeNativeJournalRetention(t *testing.T) {
	opt := Options{File: filepath.Join(t.TempDir(), "system.jsonl"), Dedup: true}
	j := New(opt)
	t.Cleanup(j.Close)
	const msg = "connection: open connection to 203.0.113.22:22 using outbound/direct[direct]: i/o timeout"
	native := Entry{Level: "ERROR", Source: "sing-box", Message: msg}
	original := j.Add(native)
	a := netip.MustParseAddr("192.0.2.10")
	b := netip.MustParseAddr("2001:db8::10")
	j.AddConnectionError(a, msg)
	j.AddConnectionError(a, msg)
	j.AddConnectionError(b, msg)
	j.AddConnectionError(netip.Addr{}, msg)
	updated := j.Add(native)
	require.Equal(t, original.ID, updated.ID, "private rows interrupted native deduplication")
	require.Equal(t, 2, updated.Count, "private rows interrupted native deduplication")

	rows := j.Find(Query{Text: "i/o timeout"}, Fields[System]).Entries
	require.Len(t, rows, 3)
	require.Equal(t, "Client connection error from 2001:db8::10: "+msg, rows[0].Message)
	require.LessOrEqual(t, rows[0].Count, 1)
	require.Equal(t, "Client connection error from 192.0.2.10: "+msg, rows[1].Message)
	require.Equal(t, 2, rows[1].Count)
	require.Equal(t, msg, rows[2].Message)
	require.Equal(t, 2, rows[2].Count)

	j.Close()
	raw, err := os.ReadFile(opt.File)
	require.NoError(t, err)
	require.Equal(t, 1, bytes.Count(raw, []byte{'\n'}), "disk did not retain only the native row: %s", raw)
	require.Contains(t, string(raw), msg)
	require.NotContains(t, string(raw), a.String())
	require.NotContains(t, string(raw), b.String())

	var out strings.Builder
	require.NoError(t, j.Export(&out, System, time.Time{}, nil))
	text := out.String()
	require.Equal(t, 1, strings.Count(text, "\n"), "export did not retain only the native row: %s", text)
	require.Contains(t, text, msg+" (×2)")

	restored := New(opt)
	defer restored.Close()
	rows = restored.Find(Query{}, Fields[System]).Entries
	require.Len(t, rows, 1, "disk reload recovered panel-only diagnostics")
	require.Equal(t, msg, rows[0].Message)
}

func TestConnectionErrorPressureKeepsLastNativeRepeat(t *testing.T) {
	const msg = "connection: open connection to 203.0.113.22:22 using outbound/direct[direct]: i/o timeout"
	native := Entry{Level: "ERROR", Source: "sing-box", Message: msg}
	cost := entryBytes(&native)
	for _, tc := range []struct {
		name        string
		count       int
		bytes       int64
		wantPrivate bool
	}{
		{"entry limit", 2, 0, true},
		{"byte limit", 20, 2 * cost, true},
		{"only native row fits", 1, 0, false},
		{"only native bytes fit", 20, cost, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "system.jsonl")
			j := New(Options{File: path, Memory: tc.count, MemoryBytes: tc.bytes, Dedup: true})
			defer j.Close()
			first := j.Add(native)
			j.Add(native)
			source := netip.MustParseAddr("192.0.2.10")
			for i := 0; i < 10; i++ {
				j.AddConnectionError(source, msg)
				source = source.Next() // Do not collapse the panel flood via deduplication.
			}
			var out strings.Builder
			require.NoError(t, j.Export(&out, System, time.Time{}, nil))
			got := out.String()
			require.Equal(t, 1, strings.Count(got, "\n"), "panel pressure changed the native export count: %s", got)
			require.Contains(t, got, msg+" (×2)")

			again := j.Add(native)
			require.Equal(t, first.ID, again.ID, "panel pressure interrupted native deduplication")
			require.Equal(t, 3, again.Count, "panel pressure interrupted native deduplication")

			panel := j.Find(Query{Text: "Client connection error from " + source.Prev().String()}, Fields[System])
			require.Equal(t, tc.wantPrivate, len(panel.Entries) == 1, "latest client companion retained")
		})
	}
}

func TestConnectionErrorPressureKeepsAllNativeCounts(t *testing.T) {
	first := Entry{Level: "ERROR", Source: "sing-box", Message: "first native error"}
	second := Entry{Level: "ERROR", Source: "sing-box", Message: "later native error"}
	third := Entry{Level: "ERROR", Source: "sing-box", Message: "third native error"}
	totalBytes := entryBytes(&first) + entryBytes(&second)
	for _, tc := range []struct {
		name        string
		count       int
		bytes       int64
		wantPrivate bool
		interleave  bool
	}{
		{"entry limit", 3, 0, true, false},
		{"byte limit", 20, totalBytes + entryBytes(&third), true, false},
		{"older diagnostic between ordinary rows", 3, 0, true, true},
		{"entries full of native rows", 2, 0, false, false},
		{"bytes full of native rows", 20, totalBytes, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "system.jsonl")
			j := New(Options{File: path, Memory: tc.count, MemoryBytes: tc.bytes, Dedup: true})
			defer j.Close()
			j.Add(first)
			j.Add(first)
			if tc.interleave {
				j.AddConnectionError(netip.MustParseAddr("192.0.2.10"), third.Message)
			}
			last := j.Add(second)
			if !tc.interleave {
				j.AddConnectionError(netip.MustParseAddr("192.0.2.10"), third.Message)
			}
			j.AddConnectionError(netip.MustParseAddr("192.0.2.11"), third.Message)

			var out strings.Builder
			require.NoError(t, j.Export(&out, System, time.Time{}, nil))
			got := out.String()
			require.Equal(t, 2, strings.Count(got, "\n"), "private pressure changed ordinary export rows: %s", got)
			require.Contains(t, got, first.Message+" (×2)")
			require.Contains(t, got, second.Message)

			panel := j.Find(Query{Text: "Client connection error from "}, Fields[System])
			if tc.wantPrivate {
				require.Len(t, panel.Entries, 1, "expected the newer diagnostic to replace the older one")
				require.Equal(t, "Client connection error from 192.0.2.11: "+third.Message, panel.Entries[0].Message)
			} else {
				require.Empty(t, panel.Entries, "companions must be omitted when only the ordinary rows fit")
			}
			updated := j.Add(second)
			require.Equal(t, last.ID, updated.ID, "panel rows interrupted ordinary deduplication")
			require.Equal(t, 2, updated.Count, "panel rows interrupted ordinary deduplication")
			require.Len(t, j.Find(Query{Text: first.Message}, Fields[System]).Entries, 1, "panel rows removed the oldest ordinary row")
			if !tc.wantPrivate {
				added := j.Add(third)
				require.Equal(t, last.ID+1, added.ID, "omitted companions consumed IDs")
			}
		})
	}
}

func TestNativeAppendReclaimsPanelCompanionBeforeOrdinaryRows(t *testing.T) {
	first := Entry{Level: "ERROR", Source: "sing-box", Message: "first native error"}
	second := Entry{Level: "ERROR", Source: "sing-box", Message: "later native error"}
	source := netip.MustParseAddr("192.0.2.10")
	for _, limit := range []struct {
		name  string
		count int
		bytes int64
	}{
		{"entry limit", 2, 0},
		{"byte limit", 20, entryBytes(&first) + entryBytes(&second)},
	} {
		for _, onDisk := range []bool{false, true} {
			name := limit.name + "/memory"
			opt := Options{Memory: limit.count, MemoryBytes: limit.bytes, Dedup: true}
			if onDisk {
				name = limit.name + "/disk"
				opt.File = filepath.Join(t.TempDir(), "system.jsonl")
			}
			t.Run(name, func(t *testing.T) {
				j := New(opt)
				defer j.Close()
				j.Add(first)
				j.Add(first)
				j.AddConnectionError(source, second.Message)
				require.Len(t, j.Find(Query{Text: source.String()}, Fields[System]).Entries, 1, "the companion should fit before the new native row")
				added := j.Add(second)
				repeat := j.Add(second)
				require.Equal(t, added.ID, repeat.ID, "the second native row did not deduplicate")
				require.Equal(t, 2, repeat.Count, "the second native row did not deduplicate")

				var out strings.Builder
				require.NoError(t, j.Export(&out, System, time.Time{}, nil))
				got := out.String()
				a, b := strings.Index(got, first.Message+" (×2)"), strings.Index(got, second.Message+" (×2)")
				require.Equal(t, 2, strings.Count(got, "\n"), "the native append did not preserve both counts: %s", got)
				require.GreaterOrEqual(t, a, 0, "first message missing: %s", got)
				require.Greater(t, b, a, "the native append did not preserve both counts in order: %s", got)
				require.NotContains(t, got, source.String())
				require.Empty(t, j.Find(Query{Text: source.String()}, Fields[System]).Entries, "the optional companion displaced an ordinary row")
			})
		}
	}
}

func TestNativeAppendUsesOrdinaryEvictionAfterReclaimingPanelRows(t *testing.T) {
	small := Entry{Level: "ERROR", Source: "sing-box", Message: "small error"}
	large := Entry{Level: "ERROR", Source: "sing-box", Message: "longer native error"}
	j := New(Options{MemoryBytes: 2 * entryBytes(&small), Dedup: true})
	defer j.Close()
	j.Add(small)
	j.AddConnectionError(netip.MustParseAddr("192.0.2.10"), small.Message)
	j.Add(large)
	rows := j.Find(Query{}, Fields[System]).Entries
	require.Len(t, rows, 1, "oversized combination did not fall back to ordinary retention")
	require.Equal(t, large.Message, rows[0].Message)
}

func TestFullJournalBatchesPanelReclamation(t *testing.T) {
	const capacity = 8
	source := netip.MustParseAddr("192.0.2.10")
	entry := Entry{Level: "ERROR", Source: "sing-box", Message: "error 00"}
	for _, limit := range []struct {
		name string
		opt  Options
	}{
		{"count", Options{Memory: capacity, Dedup: true}},
		{"bytes", Options{Memory: 2 * capacity, MemoryBytes: capacity * entryBytes(&entry), Dedup: true}},
	} {
		for _, panel := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/incoming-panel=%t", limit.name, panel), func(t *testing.T) {
				j := New(limit.opt)
				defer j.Close()
				add := func(i int, panel bool) {
					message := fmt.Sprintf("error %02d", i)
					if panel {
						j.AddConnectionError(source, message)
					} else {
						native := entry
						native.Message = message
						j.Add(native)
					}
				}
				assertIDs := func(want ...uint64) {
					t.Helper()
					rows := j.Find(Query{}, Fields[System]).Entries
					ids := make([]uint64, 0, len(rows))
					for _, row := range rows {
						ids = append(ids, row.ID)
					}
					require.Equal(t, want, ids, "newest-first history IDs")
				}
				for i := range capacity {
					add(i, i%2 == 1)
				}
				add(8, panel)
				// Keep every ordinary row and the newest old companion,
				// leaving two slots free for the next burst.
				assertIDs(9, 8, 7, 5, 3, 1)
				add(9, true)
				add(10, false)
				assertIDs(11, 10, 9, 8, 7, 5, 3, 1)
			})
		}
	}
}

func TestPanelByteReclamationKeepsNewerCompanionsWhenOneLargeRowIsEnough(t *testing.T) {
	first := Entry{Level: "ERROR", Source: "sing-box", Message: "first native error"}
	second := Entry{Level: "ERROR", Source: "sing-box", Message: "later native error"}
	const older = "older companion "
	const newer = "newer companion"
	const incoming = "incoming companion"
	large := Entry{Level: "ERROR", Source: "sing-box", Message: older + strings.Repeat("x", 2048)}
	small := Entry{Level: "ERROR", Source: "sing-box", Message: newer}
	budget := entryBytes(&first) + entryBytes(&second) + entryBytes(&large) + entryBytes(&small)
	j := New(Options{Memory: 20, MemoryBytes: budget, Dedup: true})
	defer j.Close()
	source := netip.MustParseAddr("192.0.2.10")
	j.Add(first)
	j.AddConnectionError(source, large.Message)
	j.Add(second)
	j.AddConnectionError(source, newer)
	j.AddConnectionError(source, incoming)

	var got []uint64
	for _, row := range j.Find(Query{}, Fields[System]).Entries {
		got = append(got, row.ID)
	}
	require.Equal(t, []uint64{5, 4, 3, 1}, got, "newest-first history IDs")
	require.LessOrEqual(t, j.ringBytes, budget-budget/4, "one eviction did not leave the target byte headroom: %d bytes retained of %d", j.ringBytes, budget)
}

func TestPanelReclamationHonorsBothHeadroomTargets(t *testing.T) {
	const capacity = 8
	entry := Entry{Level: "ERROR", Source: "sing-box", Message: "error 00"}
	j := New(Options{Memory: capacity, MemoryBytes: capacity * entryBytes(&entry), Dedup: true})
	defer j.Close()
	source := netip.MustParseAddr("192.0.2.10")
	for i := range capacity {
		entry.Message = fmt.Sprintf("error %02d", i)
		if i%3 == 0 {
			j.Add(entry)
		} else {
			j.AddConnectionError(source, entry.Message)
		}
	}

	// Both budgets are full. Count headroom requires three evictions, but the
	// larger incoming row needs a fourth to also meet the byte target.
	j.AddConnectionError(source, "error 08 with more detail")
	var got []uint64
	for _, row := range j.Find(Query{}, Fields[System]).Entries {
		got = append(got, row.ID)
	}
	require.Equal(t, []uint64{9, 8, 7, 4, 1}, got, "newest-first history IDs")
}
