package catalog

import (
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPresetReintroducedOffEntryIsNotDeleted(t *testing.T) {
	g := model.Group{Name: "preset", Target: "direct", Disabled: true, Entries: []string{"off.example", "local.example"}, DisabledEntries: []string{"OFF.EXAMPLE"}, Preset: &model.Preset{ID: "test", Version: "old", Base: []string{"off.example", "deleted.example"}, AutoUpdate: true}}
	g, _ = Update(g, Preset{ID: "test", Domains: []string{"other.example"}})
	g, _ = Update(g, Preset{ID: "test", Domains: []string{"off.example", "deleted.example", "other.example"}})
	require.Contains(t, g.Entries, "off.example", "merge = %v", g.Entries)
	require.Contains(t, g.Entries, "local.example", "merge = %v", g.Entries)
	require.NotContains(t, g.Entries, "deleted.example", "merge = %v", g.Entries)
	require.True(t, g.Disabled, "activation state lost: %+v", g)
	require.True(t, g.Preset.AutoUpdate, "activation state lost: %+v", g)
	require.Equal(t, []string{"OFF.EXAMPLE"}, g.DisabledEntries, "activation state lost: %+v", g)
	g.Disabled = false
	require.NotContains(t, slices.Collect(g.ActiveEntries()), "off.example", "reintroduced off entry became active")
}

func TestPresetUpdateDoesNotReopenExcludedSuffixes(t *testing.T) {
	g := model.Group{
		Entries:         []string{"disabled.example", "manual.deleted.example"},
		DisabledEntries: []string{"disabled.example"},
		Preset: &model.Preset{
			ID: "test", Base: []string{"disabled.example", "child.deleted.example"},
		},
	}
	p := Preset{ID: "test", Domains: []string{
		"disabled.example", "cdn.disabled.example", "child.deleted.example",
		"deleted.example", "unrelated.example",
	}}
	g, diff := Update(g, p)
	require.Equal(t, []string{"disabled.example", "manual.deleted.example", "unrelated.example"}, g.Entries)
	require.Equal(t, []string{"unrelated.example"}, diff.Added)
	g, diff = Update(g, p)
	require.Empty(t, diff.Added, "repeated update reopened exclusions: %v (%+v)", g.Entries, diff)
	require.NotContains(t, g.Entries, "cdn.disabled.example", "repeated update reopened exclusions: %v (%+v)", g.Entries, diff)
	require.NotContains(t, g.Entries, "deleted.example", "repeated update reopened exclusions: %v (%+v)", g.Entries, diff)
}

func TestPresetUpdateDoesNotReopenExcludedPrefixes(t *testing.T) {
	g := model.Group{
		Entries:         []string{"192.0.2.11", "192.0.2.12/32"},
		DisabledEntries: []string{"192.0.2.11/32"},
		Preset:          &model.Preset{ID: "test", Base: []string{"192.0.2.11/32", "2001:db8::/64"}},
	}
	p := Preset{ID: "test", Prefixes: []string{
		"192.0.2.11/32", "192.0.2.0/28", "192.0.2.12/32",
		"2001:db8::5/128", "2001:db8:0:1::/64",
	}}
	wantAdded := []string{"2001:db8:0:1::/64"}
	for i := range 2 {
		var diff Diff
		g, diff = Update(g, p)
		want := []string{"192.0.2.12/32", "2001:db8:0:1::/64"}
		require.Equal(t, want, slices.Collect(g.ActiveEntries()), "update %d active entries", i)
		require.Contains(t, g.Entries, "192.0.2.11/32", "update %d lost exclusion history: %+v", i, g)
		require.Contains(t, g.Preset.Base, "2001:db8::/64", "update %d lost exclusion history: %+v", i, g)
		if len(wantAdded) == 0 {
			require.Empty(t, diff.Added, "update %d: preview diff = %+v", i, diff)
		} else {
			require.Equal(t, wantAdded, diff.Added, "update %d: preview diff = %+v", i, diff)
		}
		require.Empty(t, diff.Removed, "update %d: preview diff = %+v", i, diff)
		wantAdded = nil
	}
}

func TestBundledPresetsDoNotRouteUnrelatedSuffixes(t *testing.T) {
	for _, tc := range []struct {
		id, retained string
		rejected     []string
	}{
		{"ru-banks", "cbr.ru", []string{"centraluniversity.ru", "cu.ru", "prodcontest.com", "tinkoff-edu.ru", "jump.taxi"}},
		{"ru-state", "zakupki.gov.ru", []string{"cbg.ru", "edu.ru", "marine.ru", "mospat.ru", "patriarchia.ru"}},
		{"ru-video", "rutube.ru", []string{"cdnvideo.ru", "cdnvideohub.com", "kinescopecdn.net"}},
		{"ru-essential", "avito.st", []string{"yandex.com", "yandex.net", "telemost.yandex.net"}},
		{"ru-social", "st-ok.cdn-vk.ru", []string{"cdn-vk.ru", "skillbox.ru", "tarantool.io", "my.games"}},
	} {
		p, ok := Find(tc.id)
		require.True(t, ok, "%s lacks %s", tc.id, tc.retained)
		require.Contains(t, p.Domains, tc.retained, "%s lacks %s", tc.id, tc.retained)
		for _, name := range tc.rejected {
			assert.NotContains(t, p.Domains, name, "%s includes unrelated suffix %s", tc.id, name)
		}
	}
}

func TestUpgrade093PresetGroups(t *testing.T) {
	// Representative 0.9.3 GitHub suffixes: one kept, one switched off, one removed.
	saved := model.Group{
		Name: "Dev", Target: "direct",
		Entries:         []string{"github.com", "githubusercontent.com", "manual.example"},
		DisabledEntries: []string{"githubusercontent.com"},
		Preset: &model.Preset{
			ID: "github", Version: "0.9.3-baseline",
			Base: []string{"github.com", "github.io", "githubusercontent.com"},
		},
	}
	optedIn := saved
	withUpdates := *saved.Preset
	withUpdates.AutoUpdate = true
	optedIn.Preset = &withUpdates
	config := model.Config{Groups: []model.Group{saved, optedIn}}
	AutoUpdate(&config)

	optedOut := config.Groups[0]
	require.Equal(t, saved.Preset.Version, optedOut.Preset.Version, "opted-out group changed: %+v", optedOut)
	require.Equal(t, saved.Entries, optedOut.Entries, "opted-out group changed: %+v", optedOut)
	require.Equal(t, saved.DisabledEntries, optedOut.DisabledEntries, "opted-out group changed: %+v", optedOut)

	got := config.Groups[1]
	active := slices.Collect(got.ActiveEntries())
	for _, domain := range []string{"github.com", "manual.example", "githubcopilot.com"} {
		assert.Contains(t, active, domain, "opted-in group lost %s: %v", domain, active)
	}
	for _, domain := range []string{"github.io", "githubusercontent.com"} {
		assert.NotContains(t, active, domain, "opted-in group reopened %s", domain)
	}
	require.NotEqual(t, saved.Preset.Version, got.Preset.Version, "group settings or revision were not preserved as expected: %+v", got)
	require.Equal(t, saved.Name, got.Name, "group settings or revision were not preserved as expected: %+v", got)
	require.Equal(t, saved.Target, got.Target, "group settings or revision were not preserved as expected: %+v", got)
	require.Equal(t, saved.DisabledEntries, got.DisabledEntries, "group settings or revision were not preserved as expected: %+v", got)
}
