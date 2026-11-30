package catalog

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestPresetJSONUsesDomainsWithoutExportMetadata(t *testing.T) {
	raw, err := data.ReadFile("presets.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{raw, mustCatalogJSON(t)} {
		var presets []map[string]json.RawMessage
		if err := json.Unmarshal(input, &presets); err != nil {
			t.Fatal(err)
		}
		for _, p := range presets {
			for _, key := range []string{"version", "source", "entries"} {
				if _, ok := p[key]; ok {
					t.Fatalf("preset %s exposes %s", p["id"], key)
				}
			}
			var domains []string
			if err := json.Unmarshal(p["domains"], &domains); err != nil || len(domains) == 0 {
				t.Fatalf("missing domains for %s: %v", p["id"], err)
			}
		}
	}
}

func mustCatalogJSON(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(Presets)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAutoUpdateDetectsContentChangesWithoutExportVersion(t *testing.T) {
	original := Presets
	defer func() { Presets = original }()
	p := Preset{ID: "test", Domains: []string{"keep.test", "deleted.test"}}
	g, _ := Update(model.Group{Name: "custom", Target: "direct"}, p)
	g.Entries = []string{"keep.test", "mine.test"}
	g.Preset.AutoUpdate = true
	previous := g.Preset.Version
	p.Domains = []string{"keep.test", "deleted.test", "new.test"}
	Presets = []Preset{p}
	c := model.Config{Groups: []model.Group{g, {Preset: &model.Preset{ID: "missing", AutoUpdate: true}}, {Preset: &model.Preset{ID: "test"}}}}
	AutoUpdate(&c)
	got := c.Groups[0]
	if !slices.Equal(got.Entries, []string{"keep.test", "mine.test", "new.test"}) || got.Preset.Version == previous || !got.Preset.AutoUpdate {
		t.Fatalf("content update lost: %+v", got)
	}
	revision := got.Preset.Version
	AutoUpdate(&c)
	if c.Groups[0].Preset.Version != revision || !slices.Equal(c.Groups[0].Entries, got.Entries) {
		t.Fatal("update is not idempotent")
	}
	if c.Groups[1].Preset.ID != "missing" || c.Groups[2].Preset.Version != "" {
		t.Fatal("updated unknown or opted-out preset")
	}
}

func TestPresetRevisionTracksRoutingContentOnly(t *testing.T) {
	p := Preset{ID: "test", Domains: []string{"a.test"}}
	installed, _ := Update(model.Group{}, p)
	initial := installed.Preset.Version
	p.Name = "Updated title"
	p.Description = "Updated description"
	p.Category = "Development"
	unchanged, _ := Update(installed, p)
	if unchanged.Preset.Version != initial {
		t.Fatal("display metadata changed routing revision")
	}
	p.Prefixes = []string{"192.0.2.0/24"}
	changed, _ := Update(unchanged, p)
	if changed.Preset.Version == initial {
		t.Fatal("prefix change did not change revision")
	}
}

func TestAutoUpdateRotatesPresetPrefixes(t *testing.T) {
	original := Presets
	t.Cleanup(func() { Presets = original })
	const (
		domain  = "media.example"
		deleted = "192.0.2.10/32"
		off     = "192.0.2.11/32"
		oldIP   = "192.0.2.12/32"
		newIP   = "192.0.2.13/32"
		overlap = "192.0.2.0/28"
		manual  = "198.51.100.7/32"
	)
	p := Preset{ID: "test", Domains: []string{domain}, Prefixes: []string{deleted, off, oldIP}}
	// The old include_prefixes request put the prefixes in both hash inputs.
	legacy := p
	legacy.Domains = append(slices.Clone(p.Domains), p.Prefixes...)
	saved, _ := Update(model.Group{Name: "Voice", Target: "direct"}, legacy)
	saved.Entries = []string{off, oldIP, manual, "local.example", domain}
	saved.DisabledEntries = []string{"192.0.2.11"}
	optedIn := saved
	presetState := *saved.Preset
	presetState.AutoUpdate = true
	optedIn.Preset = &presetState
	c := model.Config{Groups: []model.Group{optedIn, saved}}
	Presets = []Preset{p}
	AutoUpdate(&c)
	if got := c.Groups[0]; got.Preset.Version != p.revision() || !slices.Equal(got.Entries, saved.Entries) {
		t.Fatalf("legacy revision recovery: %+v", got)
	}

	// Rotate managed hosts without changing the domain list. An IP that the
	// user already added must stay manual even when the catalog also lists it.
	Presets[0].Prefixes = []string{newIP, manual}
	AutoUpdate(&c)
	if got := c.Groups[0]; !slices.Equal(got.Entries, []string{newIP, manual, "local.example", domain}) {
		t.Fatalf("rotated entries: %v", got.Entries)
	}

	// Both kinds of exclusion survive a round trip. An overlapping prefix
	// is a separate entry, not a subtraction from the catalog's address space.
	Presets[0].Prefixes = []string{overlap, deleted, off, newIP}
	AutoUpdate(&c)
	got := c.Groups[0]
	want := []string{overlap, off, newIP, manual, "local.example", domain}
	active := []string{overlap, newIP, manual, "local.example", domain}
	if !slices.Equal(got.Entries, want) || !slices.Equal(slices.Collect(got.ActiveEntries()), active) ||
		!slices.Equal(got.DisabledEntries, saved.DisabledEntries) || !got.Preset.AutoUpdate {
		t.Fatalf("updated group: %+v (active %v)", got, slices.Collect(got.ActiveEntries()))
	}
	AutoUpdate(&c)
	repeated, diff := Update(got, Presets[0])
	if !reflect.DeepEqual(c.Groups[0], got) || !reflect.DeepEqual(repeated, got) || len(diff.Added) != 0 || len(diff.Removed) != 0 {
		t.Fatalf("repeated merge changed group: %+v (%+v)", repeated, diff)
	}
	if !reflect.DeepEqual(c.Groups[1], saved) {
		t.Fatal("automatic update changed the opted-out group")
	}
	preview, _ := Update(c.Groups[1], Presets[0])
	if !slices.Equal(preview.Entries, want) || preview.Preset.AutoUpdate || preview.Preset.Version != got.Preset.Version {
		t.Fatalf("explicit preview disagrees with automatic merge: %+v", preview)
	}
}
