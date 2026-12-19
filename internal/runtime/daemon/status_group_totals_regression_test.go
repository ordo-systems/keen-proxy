package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
	if got.Groups != 2 || got.Entries != 3 {
		t.Fatalf("status groups = %d, entries = %d; want 2 groups and 3 entries", got.Groups, got.Entries)
	}
}
