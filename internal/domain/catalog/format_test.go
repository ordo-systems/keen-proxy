package catalog

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestPresetJSONUsesDomainsWithoutExportMetadata(t *testing.T) {
	raw, err := data.ReadFile("presets.json")
	require.NoError(t, err)
	for _, input := range [][]byte{raw, mustCatalogJSON(t)} {
		var presets []map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(input, &presets))
		for _, p := range presets {
			for _, key := range []string{"version", "source", "entries"} {
				require.NotContains(t, p, key, "preset %s exposes %s", p["id"], key)
			}
			var domains []string
			require.NoError(t, json.Unmarshal(p["domains"], &domains), "missing domains for %s", p["id"])
			require.NotEmpty(t, domains, "missing domains for %s", p["id"])
		}
	}
}

func mustCatalogJSON(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(Presets)
	require.NoError(t, err)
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
	require.Equal(t, []string{"keep.test", "mine.test", "new.test"}, got.Entries, "content update lost: %+v", got)
	require.NotEqual(t, previous, got.Preset.Version, "content update lost: %+v", got)
	require.True(t, got.Preset.AutoUpdate, "content update lost: %+v", got)
	revision := got.Preset.Version
	AutoUpdate(&c)
	require.Equal(t, revision, c.Groups[0].Preset.Version, "update is not idempotent")
	require.Equal(t, got.Entries, c.Groups[0].Entries, "update is not idempotent")
	require.Equal(t, "missing", c.Groups[1].Preset.ID, "updated unknown or opted-out preset")
	require.Empty(t, c.Groups[2].Preset.Version, "updated unknown or opted-out preset")
}

func TestPresetRevisionTracksRoutingContentOnly(t *testing.T) {
	p := Preset{ID: "test", Domains: []string{"a.test"}}
	installed, _ := Update(model.Group{}, p)
	initial := installed.Preset.Version
	p.Name = "Updated title"
	p.Description = "Updated description"
	p.Category = "Development"
	unchanged, _ := Update(installed, p)
	require.Equal(t, initial, unchanged.Preset.Version, "display metadata changed routing revision")
	p.Prefixes = []string{"192.0.2.0/24"}
	changed, _ := Update(unchanged, p)
	require.NotEqual(t, initial, changed.Preset.Version, "prefix change did not change revision")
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
	require.Equal(t, p.revision(), c.Groups[0].Preset.Version, "legacy revision recovery: %+v", c.Groups[0])
	require.Equal(t, saved.Entries, c.Groups[0].Entries, "legacy revision recovery: %+v", c.Groups[0])

	// Rotate managed hosts without changing the domain list. An IP that the
	// user already added must stay manual even when the catalog also lists it.
	Presets[0].Prefixes = []string{newIP, manual}
	AutoUpdate(&c)
	require.Equal(t, []string{newIP, manual, "local.example", domain}, c.Groups[0].Entries, "rotated entries")

	// Both kinds of exclusion survive a round trip, and a newly bundled
	// broader prefix cannot reopen either excluded address.
	Presets[0].Prefixes = []string{overlap, deleted, off, newIP}
	AutoUpdate(&c)
	got := c.Groups[0]
	want := []string{off, newIP, manual, "local.example", domain}
	active := []string{newIP, manual, "local.example", domain}
	require.Equal(t, want, got.Entries, "updated group: %+v", got)
	require.Equal(t, active, slices.Collect(got.ActiveEntries()), "updated group active entries: %+v", got)
	require.Equal(t, saved.DisabledEntries, got.DisabledEntries, "updated group: %+v", got)
	require.True(t, got.Preset.AutoUpdate, "updated group: %+v", got)
	AutoUpdate(&c)
	repeated, diff := Update(got, Presets[0])
	require.Equal(t, got, c.Groups[0], "repeated merge changed group")
	require.Equal(t, got, repeated, "repeated merge changed group: %+v (%+v)", repeated, diff)
	require.Empty(t, diff.Added, "repeated merge changed group: %+v (%+v)", repeated, diff)
	require.Empty(t, diff.Removed, "repeated merge changed group: %+v (%+v)", repeated, diff)
	require.Equal(t, saved, c.Groups[1], "automatic update changed the opted-out group")
	preview, _ := Update(c.Groups[1], Presets[0])
	require.Equal(t, want, preview.Entries, "explicit preview disagrees with automatic merge: %+v", preview)
	require.False(t, preview.Preset.AutoUpdate, "explicit preview disagrees with automatic merge: %+v", preview)
	require.Equal(t, got.Preset.Version, preview.Preset.Version, "explicit preview disagrees with automatic merge: %+v", preview)
}
