package lists

import (
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestDisabledEntriesFallThroughInOrder(t *testing.T) {
	groups := []model.Group{
		{Target: model.TargetBlock, Entries: []string{"Example.COM", "192.0.2.0/24"}, DisabledEntries: []string{"*.example.com", "192.0.2.17/24"}},
		{Target: model.TargetDirect, Entries: []string{"example.com", "192.0.2.0/24"}},
	}
	m := New(groups)
	require.Equal(t, 1, m.Domain("www.example.com"), "domain group")
	require.Equal(t, 1, m.Addr(netip.MustParseAddr("192.0.2.42")), "address group")
	groups[1].Disabled = true
	m = New(groups)
	require.Equal(t, NoMatch, m.Domain("example.com"), "inactive rule still matches")
	require.Equal(t, NoMatch, m.Addr(netip.MustParseAddr("192.0.2.42")), "inactive rule still matches")
}
