package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestStatusCountsEntriesAcrossGroups(t *testing.T) {
	_, cfg := scopeProjectionFixtures()
	cfg.Groups = []model.Group{
		{Name: "Work", Entries: []string{"work.example"}},
		{Name: "Personal", Entries: []string{"personal.example", "192.0.2.0/24"}},
	}

	// Use only the snapshot, not the fixture's placeholder listener handles.
	d := &Daemon{cfg: cfg}
	got := d.Status(t.Context())
	require.Equal(t, 2, got.Groups)
	require.Equal(t, 3, got.Entries)
}
