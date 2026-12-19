package model

import "testing"

func TestLocalPresetValidationKeepsDiagnosticOrder(t *testing.T) {
	cfg := &Config{LocalPresets: []LocalPreset{
		{ID: "work", Name: "Work", Entries: []string{"work.example"}},
		{ID: "work", Name: " ", Entries: []string{"office.example", "office.example"}},
		{ID: "home", Name: "Home", Entries: []string{"home.example"}, DisabledEntries: []string{"old.example"}},
	}}
	cfg.Defaults()

	const want = `invalid configuration:
  local_presets[1].id: duplicate id "work"
  local_presets[1].name: required
  local_presets[1].entries[1]: duplicate entry
  local_presets[2].disabled_entries[0]: not in entries`
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() accepted invalid local presets")
	}
	got := err.Error()
	if got != want {
		t.Fatalf("Validate() diagnostics = %q; want %q", got, want)
	}
}
