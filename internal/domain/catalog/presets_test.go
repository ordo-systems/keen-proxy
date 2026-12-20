package catalog

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCatalogAndManagedUpdates(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Presets {
		require.NotEmpty(t, p.ID, "invalid preset: %+v", p)
		require.False(t, seen[p.ID], "duplicate preset: %+v", p)
		require.NotEmpty(t, p.Domains, "empty domains: %+v", p)
		seen[p.ID] = true
		for _, s := range p.Domains {
			_, e := model.ParseEntry(s)
			require.NoError(t, e, "preset %s entry %s", p.ID, s)
		}
	}
	// Saved groups refer to these IDs by name. Adding a preset must not break CI.
	for _, id := range strings.Fields(`
		apple aqara atlassian battlenet battleye claude codeium deepl discord docker
		ea epic gemini github gitlab google ha-cloud hue manus microsoft miro netflix
		nintendo notion nvidia openai playstation riot ru-banks ru-essential ru-finance
		ru-sber ru-social ru-state ru-video signal slack smartthings sonos spotify steam
		supercell telegram telemost tidal tiktok tmdb tuya twitch vimeo vk warthunder
		wb-games whatsapp windsurf xbox xiaomi yandex yandex-home yeelight youtube zoom
	`) {
		assert.True(t, seen[id], "missing bundled preset ID %q", id)
	}

	old := model.Group{Name: "custom title", Target: "direct", Entries: []string{"keep.test", "mine.test"}, Preset: &model.Preset{ID: "test", Version: "old", Base: []string{"keep.test", "deleted.test"}}}
	p := Preset{ID: "test", Domains: []string{"keep.test", "deleted.test", "new.test"}}
	g, diff := Update(old, p)
	require.Equal(t, []string{"keep.test", "mine.test", "new.test"}, g.Entries)
	require.Equal(t, old.Name, g.Name, "group: %+v diff: %+v", g, diff)
	require.Equal(t, old.Target, g.Target, "group: %+v diff: %+v", g, diff)
	require.Equal(t, p.revision(), g.Preset.Version, "group: %+v diff: %+v", g, diff)
	require.Equal(t, []string{"new.test"}, diff.Added, "group: %+v diff: %+v", g, diff)
}

func TestUserAdditionSurvivesCatalogRoundTrip(t *testing.T) {
	g := model.Group{Entries: []string{"a.test", "mine.test"}, Preset: &model.Preset{ID: "t", Version: "1", Base: []string{"a.test", "excluded.test"}}}
	g, _ = Update(g, Preset{ID: "t", Domains: []string{"a.test", "mine.test", "excluded.test"}})
	require.Equal(t, []string{"a.test", "excluded.test"}, g.Preset.Base, "base after overlap")
	g, _ = Update(g, Preset{ID: "t", Domains: []string{"a.test"}})
	require.Contains(t, g.Entries, "mine.test", "manual addition lost")
}
