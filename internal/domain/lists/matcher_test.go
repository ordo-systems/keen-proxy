package lists

import (
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
)

func TestMatcher(t *testing.T) {
	m := New([]model.Group{
		{Name: "tunnel", Target: "fi", Entries: []string{"youtube.com", "*.googlevideo.com", "149.154.160.0/20"}},
		{Name: "block", Target: model.TargetBlock, Entries: []string{"ads.youtube.com", "youtube.com", "1.2.3.4"}},
	})

	domains := map[string]int{
		"youtube.com":               0,
		"WWW.YouTube.com.":          0,
		"r1.sn-abc.googlevideo.com": 0,
		"ads.youtube.com":           1, // Longer suffix from another group.
		"notyoutube.com":            NoMatch,
		"com":                       NoMatch,
		"":                          NoMatch,
	}
	for d, want := range domains {
		assert.Equal(t, want, m.Domain(d), "Domain(%q)", d)
	}

	addrs := map[string]int{
		"149.154.167.99": 0,
		"::ffff:1.2.3.4": 1,
		"8.8.8.8":        NoMatch,
	}
	for a, want := range addrs {
		assert.Equal(t, want, m.Addr(netip.MustParseAddr(a)), "Addr(%s)", a)
	}
}
