package filterlist

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func BenchmarkParse100K(b *testing.B) {
	var text strings.Builder
	for i := 0; i < 100000; i++ {
		fmt.Fprintf(&text, "%06d.tracker.test\n", i)
	}
	data := text.String()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p, err := Parse(strings.NewReader(data))
		if err != nil || len(p.Domains) != 100000 {
			require.FailNowf(b, "unexpected parse result", "err=%v domains=%d", err, len(p.Domains))
		}
	}
}
