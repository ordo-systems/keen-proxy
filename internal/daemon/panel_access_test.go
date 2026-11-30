package daemon

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// A tokenless editor must not change panel access, even when a token holder
// changed it after the editor read the configuration.
func TestRestrictedApplyKeepsCommittedPanelAccess(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	base := quietConfig(t)
	base.API.NoTokenFrom = []string{"192.168.7.0/24"}
	if err := d.Apply(t.Context(), base); err != nil {
		t.Fatal(err)
	}
	read := d.Config().Clone()
	read.Revision = "" // Older clients send no revision.

	narrowed := d.Config().Clone()
	narrowed.API.NoTokenFrom = nil
	if err := d.Apply(t.Context(), narrowed); err != nil {
		t.Fatal(err)
	}
	restricted := RestrictPanelAccess(t.Context())
	if err := d.Apply(restricted, read); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("tokenless Apply over a newer panel access change: %v", err)
	}
	if got := d.Config().API.NoTokenFrom; len(got) != 0 {
		t.Fatalf("tokenless Apply restored token-exempt networks: %v", got)
	}

	edit := d.Config().Clone()
	edit.Revision = ""
	edit.Groups = append(edit.Groups, model.Group{Name: "g", Target: model.TargetDirect, Entries: []string{"example.com"}})
	if err := d.Apply(restricted, edit); err != nil {
		t.Fatalf("tokenless Apply without panel access changes: %v", err)
	}
	if !slices.ContainsFunc(d.Config().Groups, func(g model.Group) bool { return g.Name == "g" }) {
		t.Fatal("tokenless routing change was not committed")
	}
}
