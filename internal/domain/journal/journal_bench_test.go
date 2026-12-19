package journal

import (
	"net/netip"
	"strconv"
	"testing"
)

func BenchmarkJournalFullRing(b *testing.B) {
	const prefix = "connection: open connection to 203.0.113.22:22 using outbound/direct[direct]: timeout "
	source := netip.MustParseAddr("192.0.2.10")
	native := Entry{Level: "ERROR", Source: "sing-box", Message: prefix + "1000000000"}

	for _, limit := range []struct {
		name        string
		rows        int
		bytes       int64
		nativeSlots int
		mixedOnly   bool
	}{
		{"Count", 2000, 0, 2000, false},
		// In Bytes/Mixed, ordinary rows fill the byte budget during warmup,
		// so timed attempts include companions rejected without compaction.
		{"Bytes", 2000, 1000 * entryBytes(&native), 1000, false},
		{"System", 3000, SystemMemoryBytes, 3000, true},
	} {
		b.Run(limit.name, func(b *testing.B) {
			for _, workload := range []struct {
				name        string
				panelEvery  int
				rollingTail bool
			}{
				{"Native", 0, false},
				{"Mixed", 2, false},
				{"Panel", 1, false},
				{"OnePanelTail", 1, true},
			} {
				if limit.mixedOnly && workload.name != "Mixed" {
					continue
				}
				b.Run(workload.name, func(b *testing.B) {
					j := New(Options{Memory: limit.rows, MemoryBytes: limit.bytes, Dedup: true})
					next := uint64(1000000000)
					add := func(panel bool) {
						message := prefix + strconv.FormatUint(next, 10)
						next++
						if panel {
							j.AddConnectionError(source, message)
						} else {
							entry := native
							entry.Message = message
							j.Add(entry)
						}
					}
					panel := func(i int) bool {
						return workload.panelEvery > 0 && i%workload.panelEvery == 0
					}
					if workload.rollingTail {
						for range limit.nativeSlots - 1 {
							add(false)
						}
					}
					for i := range 3 * limit.rows {
						add(panel(i))
					}
					i := 0
					for b.Loop() {
						add(panel(i))
						i++
					}
				})
			}
		})
	}
}
