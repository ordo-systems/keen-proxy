package model

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLocalPresetsOmittedInOldConfig(t *testing.T) {
	cfg, err := Parse([]byte(validYAML))
	require.NoError(t, err)
	require.Nil(t, cfg.LocalPresets, "omitted presets")
	for name, marshal := range map[string]func() ([]byte, error){
		"YAML": cfg.Marshal,
		"JSON": func() ([]byte, error) { return json.Marshal(cfg) },
	} {
		raw, err := marshal()
		require.NoError(t, err)
		assert.NotContains(t, string(raw), "local_presets", "%s includes absent local_presets", name)
	}
}

func TestLocalPresetRoundTripAndActivation(t *testing.T) {
	cfg, err := Parse([]byte(validYAML + `
local_presets:
  - id: example-list
    name: "Example rul\u00e9s"
    entries: ["Example.COM", "192.0.2.0/24", "2001:db8::7", "198.51.100.7"]
    disabled_entries: ["*.example.com", "2001:db8::7/128"]
`))
	require.NoError(t, err)
	want := []LocalPreset{{
		ID:              "example-list",
		Name:            "Example rul\u00e9s",
		Entries:         []string{"Example.COM", "192.0.2.0/24", "2001:db8::7", "198.51.100.7"},
		DisabledEntries: []string{"*.example.com", "2001:db8::7/128"},
	}}
	yaml, err := cfg.Marshal()
	require.NoError(t, err)
	fromYAML, err := Parse(yaml)
	require.NoError(t, err)
	rawJSON, err := json.Marshal(cfg)
	require.NoError(t, err)
	var fromJSON Config
	require.NoError(t, json.Unmarshal(rawJSON, &fromJSON))
	for _, restored := range []*Config{cfg, fromYAML, &fromJSON, cfg.Clone()} {
		require.Equal(t, want, restored.LocalPresets, "restored presets")
		require.Len(t, restored.Groups, 2, "local presets modified routing groups")
		require.Nil(t, restored.Groups[0].Preset, "local presets modified routing groups")
		require.Nil(t, restored.Groups[1].Preset, "local presets modified routing groups")
		preset := restored.LocalPresets[0]
		active := []string{"192.0.2.0/24", "198.51.100.7"}
		assert.Equal(t, active, slices.Collect(preset.ActiveEntries()), "active preset entries")
		group := Group{Entries: preset.Entries, DisabledEntries: preset.DisabledEntries}
		assert.Equal(t, active, slices.Collect(group.ActiveEntries()), "active copied group entries")
	}
}

func TestLocalPresetUnknownFieldRejected(t *testing.T) {
	_, err := Parse([]byte(validYAML + `
local_presets:
  - id: example
    name: Example
    target: direct
`))
	require.ErrorContains(t, err, "field target not found", "expected rejection of a group-only field")
}

func TestLocalPresetValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"empty ID", func(c *Config) { c.LocalPresets[0].ID = "" }, "local_presets[0].id"},
		{"invalid ID", func(c *Config) { c.LocalPresets[0].ID = "-Example_" }, "local_presets[0].id"},
		{"long ID", func(c *Config) { c.LocalPresets[0].ID = strings.Repeat("a", 41) }, "up to 40"},
		{"duplicate ID", func(c *Config) {
			c.LocalPresets = append(c.LocalPresets, LocalPreset{ID: "example", Name: "Other"})
		}, "local_presets[1].id: duplicate"},
		{"blank name", func(c *Config) { c.LocalPresets[0].Name = " \t\n" }, "name: required"},
		{"long name", func(c *Config) { c.LocalPresets[0].Name = strings.Repeat("\u00e9", 65) }, "up to 64"},
		{"invalid UTF-8 name", func(c *Config) { c.LocalPresets[0].Name = "\xff" }, "name: must be valid UTF-8"},
		{"invalid entry", func(c *Config) { c.LocalPresets[0].Entries = []string{"https://example.com"} }, "entries[0]: not a domain"},
		{"invalid UTF-8 entry", func(c *Config) { c.LocalPresets[0].Entries = []string{"example.com # \xff"} }, "entries[0]: must be valid UTF-8"},
		{"long entry", func(c *Config) {
			c.LocalPresets[0].Entries = []string{"example.com # " + strings.Repeat("x", MaxLocalPresetEntryBytes)}
		}, "entries[0]: exceeds"},
		{"duplicate domain", func(c *Config) {
			c.LocalPresets[0].Entries = []string{"EXAMPLE.COM", ".example.com."}
		}, "entries[1]: duplicate"},
		{"duplicate prefix", func(c *Config) {
			c.LocalPresets[0].Entries = []string{"192.0.2.1/24", "192.0.2.0/24"}
		}, "entries[1]: duplicate"},
		{"invalid disabled entry", func(c *Config) {
			c.LocalPresets[0].DisabledEntries = []string{"*localhost"}
		}, "disabled_entries[0]: not a domain"},
		{"unknown disabled entry", func(c *Config) {
			c.LocalPresets[0].DisabledEntries = []string{"other.example"}
		}, "disabled_entries[0]: not in entries"},
		{"duplicate disabled entry", func(c *Config) {
			c.LocalPresets[0].DisabledEntries = []string{"Example.COM", "*.example.com"}
		}, "disabled_entries[1]: duplicate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{LocalPresets: []LocalPreset{{ID: "example", Name: "Example", Entries: []string{"example.com"}}}}
			cfg.Defaults()
			tc.edit(cfg)
			require.ErrorContains(t, cfg.Validate(), tc.want)
		})
	}
}

func TestLocalPresetBudgets(t *testing.T) {
	for _, tc := range []struct {
		name    string
		presets []LocalPreset
		want    string
	}{
		{"preset count", make([]LocalPreset, MaxLocalPresets+1), "local_presets: at most"},
		{"entries per preset", []LocalPreset{{Entries: make([]string, MaxLocalPresetEntries+1)}}, "local_presets[0].entries: at most"},
		{"disabled markers per preset", []LocalPreset{{DisabledEntries: make([]string, MaxLocalPresetEntries+1)}}, "local_presets[0].disabled_entries: at most"},
		{"total values", []LocalPreset{
			{Entries: make([]string, MaxLocalPresetEntries), DisabledEntries: make([]string, MaxLocalPresetEntries)},
			{Entries: []string{"example.com"}},
		}, "local_presets: at most 40000 entry values"},
		{"total entry bytes", []LocalPreset{{
			Entries: slices.Repeat([]string{strings.Repeat("x", MaxLocalPresetEntryBytes)}, MaxLocalPresetTotalBytes/MaxLocalPresetEntryBytes+1),
		}}, "local_presets: at most 1048576 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{LocalPresets: tc.presets}
			cfg.Defaults()
			require.ErrorContains(t, cfg.Validate(), tc.want)
		})
	}
}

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
	require.EqualError(t, cfg.Validate(), want)
}
