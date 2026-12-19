package catalog

import (
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestPresetReintroducedOffEntryIsNotDeleted(t *testing.T) {
	g := model.Group{Name: "preset", Target: "direct", Disabled: true, Entries: []string{"off.example", "local.example"}, DisabledEntries: []string{"OFF.EXAMPLE"}, Preset: &model.Preset{ID: "test", Version: "old", Base: []string{"off.example", "deleted.example"}, AutoUpdate: true}}
	g, _ = Update(g, Preset{ID: "test", Domains: []string{"other.example"}})
	g, _ = Update(g, Preset{ID: "test", Domains: []string{"off.example", "deleted.example", "other.example"}})
	if !slices.Contains(g.Entries, "off.example") || !slices.Contains(g.Entries, "local.example") || slices.Contains(g.Entries, "deleted.example") {
		t.Fatalf("merge = %v", g.Entries)
	}
	if !g.Disabled || !g.Preset.AutoUpdate || !slices.Equal(g.DisabledEntries, []string{"OFF.EXAMPLE"}) {
		t.Fatalf("activation state lost: %+v", g)
	}
	g.Disabled = false
	if slices.Contains(slices.Collect(g.ActiveEntries()), "off.example") {
		t.Fatal("reintroduced off entry became active")
	}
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
	if !slices.Equal(g.Entries, []string{"disabled.example", "manual.deleted.example", "unrelated.example"}) {
		t.Fatalf("entries = %v", g.Entries)
	}
	if !slices.Equal(diff.Added, []string{"unrelated.example"}) {
		t.Fatalf("preview additions = %v", diff.Added)
	}
	g, diff = Update(g, p)
	if len(diff.Added) != 0 || slices.Contains(g.Entries, "cdn.disabled.example") || slices.Contains(g.Entries, "deleted.example") {
		t.Fatalf("repeated update reopened exclusions: %v (%+v)", g.Entries, diff)
	}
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
		if got := slices.Collect(g.ActiveEntries()); !slices.Equal(got, want) {
			t.Fatalf("update %d: active entries = %v, want %v", i, got, want)
		}
		if !slices.Contains(g.Entries, "192.0.2.11/32") || !slices.Contains(g.Preset.Base, "2001:db8::/64") {
			t.Fatalf("update %d lost exclusion history: %+v", i, g)
		}
		if !slices.Equal(diff.Added, wantAdded) || len(diff.Removed) != 0 {
			t.Fatalf("update %d: preview diff = %+v", i, diff)
		}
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
		if !ok || !slices.Contains(p.Domains, tc.retained) {
			t.Fatalf("%s lacks %s", tc.id, tc.retained)
		}
		for _, name := range tc.rejected {
			if slices.Contains(p.Domains, name) {
				t.Errorf("%s includes unrelated suffix %s", tc.id, name)
			}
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

	if got := config.Groups[0]; got.Preset.Version != saved.Preset.Version ||
		!slices.Equal(got.Entries, saved.Entries) || !slices.Equal(got.DisabledEntries, saved.DisabledEntries) {
		t.Fatalf("opted-out group changed: %+v", got)
	}
	got := config.Groups[1]
	active := slices.Collect(got.ActiveEntries())
	for _, domain := range []string{"github.com", "manual.example", "githubcopilot.com"} {
		if !slices.Contains(active, domain) {
			t.Errorf("opted-in group lost %s: %v", domain, active)
		}
	}
	for _, domain := range []string{"github.io", "githubusercontent.com"} {
		if slices.Contains(active, domain) {
			t.Errorf("opted-in group reopened %s", domain)
		}
	}
	if got.Preset.Version == saved.Preset.Version || got.Name != saved.Name || got.Target != saved.Target ||
		!slices.Equal(got.DisabledEntries, saved.DisabledEntries) {
		t.Fatalf("group settings or revision were not preserved as expected: %+v", got)
	}
}
