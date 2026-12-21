package model

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const nativeTestDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestNativeRuleSetsRoundTrip(t *testing.T) {
	cfg, err := Parse([]byte(`
native_rule_sets:
  - {id: uploaded, name: Uploaded list, digest: ` + nativeTestDigest + `}
  - {id: remote, name: Remote list, digest: ` + nativeTestDigest + `, url: "https://files.example:443/list.srs?q=v"}
groups:
  - {name: Manual and native, target: direct, entries: [example.com], native_rule_sets: [uploaded, remote]}
  - {name: Can be reused, target: direct, disabled: true, native_rule_sets: [uploaded]}
`))
	require.NoError(t, err)
	portable, err := cfg.Marshal()
	require.NoError(t, err)
	fromYAML, err := Parse(portable)
	require.NoError(t, err)
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	var fromJSON Config
	require.NoError(t, json.Unmarshal(raw, &fromJSON))
	require.NoError(t, fromJSON.Validate())
	want := []NativeRuleSet{
		{ID: "uploaded", Name: "Uploaded list", Digest: nativeTestDigest},
		{ID: "remote", Name: "Remote list", Digest: nativeTestDigest, URL: "https://files.example:443/list.srs?q=v"},
	}
	for _, c := range []*Config{cfg, cfg.Clone(), fromYAML, &fromJSON} {
		require.Equal(t, want, c.NativeRuleSets, "round trip lost native sources")
		require.Equal(t, []string{"uploaded", "remote"}, c.Groups[0].NativeRuleSets, "round trip lost group references")
		require.Equal(t, []string{"uploaded"}, c.Groups[1].NativeRuleSets, "round trip lost group references")
	}
}

func TestNativeRuleSetsDoNotExpandLegacyConfig(t *testing.T) {
	cfg, err := Parse([]byte(validYAML))
	require.NoError(t, err)
	rawYAML, err := cfg.Marshal()
	require.NoError(t, err)
	rawJSON, err := json.Marshal(cfg)
	require.NoError(t, err)
	for _, field := range []string{"native_rule_sets", "geosite_url"} {
		require.NotContains(t, string(rawYAML), field, "an old configuration must not acquire an empty %s field", field)
		require.NotContains(t, string(rawJSON), field, "an old configuration must not acquire an empty %s field", field)
	}
}

func TestGeoSiteCatalogConfig(t *testing.T) {
	const catalog = "https://lists.example/geosite.dat?token=private-token"
	base := &Config{GeoSiteURL: catalog}
	base.Defaults()
	require.NoError(t, base.Validate(), "catalog alone should be valid")
	base.NativeRuleSets = []NativeRuleSet{{ID: "selection", Name: "Selection", Digest: nativeTestDigest, URL: catalog, GeoSiteTags: "github"}}
	base.Groups = []Group{{Name: "Routes", Target: TargetDirect, NativeRuleSets: []string{"selection"}}}
	require.NoError(t, base.Validate(), "selection with matching catalog should be valid")
	for _, tc := range []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{"orphan selection", func(c *Config) { c.GeoSiteURL = "" }, "requires geosite_url"},
		{"missing provenance", func(c *Config) { c.NativeRuleSets[0].URL = "" }, "source URL required"},
		{"mismatched provenance", func(c *Config) { c.NativeRuleSets[0].URL += "&mirror=1" }, "must match geosite_url"},
		{"invalid registration without selections", func(c *Config) {
			c.GeoSiteURL, c.NativeRuleSets, c.Groups = "http://lists.example/private-token", nil, nil
		}, "geosite_url: expected an HTTPS URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base.Clone()
			tc.change(cfg)
			err := cfg.Validate()
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "private-token")
		})
	}
}

func TestNativeRuleSetValidation(t *testing.T) {
	base := &Config{
		NativeRuleSets: []NativeRuleSet{{ID: "upload-1", Name: "List", Digest: nativeTestDigest}},
		Groups:         []Group{{Name: "Routing", Target: TargetDirect, NativeRuleSets: []string{"upload-1"}}},
	}
	base.Defaults()
	for _, tc := range []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{"unsafe ID", func(c *Config) { c.NativeRuleSets[0].ID = "../list" }, ".id:"},
		{"long ID", func(c *Config) { c.NativeRuleSets[0].ID = strings.Repeat("a", 41) }, ".id:"},
		{"duplicate ID", func(c *Config) { c.NativeRuleSets = append(c.NativeRuleSets, c.NativeRuleSets[0]) }, "duplicate ID"},
		{"empty name", func(c *Config) { c.NativeRuleSets[0].Name = " " }, ".name:"},
		{"uppercase digest", func(c *Config) { c.NativeRuleSets[0].Digest = strings.ToUpper(nativeTestDigest) }, ".digest:"},
		{"missing digest", func(c *Config) { c.NativeRuleSets[0].Digest = "" }, ".digest:"},
		{"HTTP URL", func(c *Config) { c.NativeRuleSets[0].URL = "http://files.example/private-token" }, ".url:"},
		{"missing host", func(c *Config) { c.NativeRuleSets[0].URL = "https://:443/private-token" }, ".url:"},
		{"invalid port", func(c *Config) { c.NativeRuleSets[0].URL = "https://files.example:65536/private-token" }, ".url:"},
		{"credentials", func(c *Config) { c.NativeRuleSets[0].URL = "https://user:private-token@files.example/list.srs" }, ".url:"},
		{"deleted source", func(c *Config) { c.NativeRuleSets = nil }, "unknown native rule set ID"},
		{"duplicate reference", func(c *Config) { c.Groups[0].NativeRuleSets = []string{"upload-1", "upload-1"} }, "duplicate native rule set ID"},
		{"disabled orphan", func(c *Config) { c.Groups[0].Disabled, c.NativeRuleSets = true, nil }, "unknown native rule set ID"},
		{"global block", func(c *Config) { c.Groups[0].Target = TargetBlock }, "ordinary Split"},
		{"Geo group", func(c *Config) { c.Groups[0].Countries = []string{"RU"} }, "ordinary Split"},
		{"UDP port group", func(c *Config) { c.Groups[0].UDPPorts = []string{"3478"} }, "ordinary Split"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base.Clone()
			tc.change(cfg)
			err := cfg.Validate()
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "private-token")
		})
	}

	// The model checks syntax; the fetch transport owns destination policy.
	base.NativeRuleSets[0].URL = "https://127.0.0.1/list.srs"
	require.NoError(t, base.Validate(), "URL syntax check must not enforce fetch destination policy")
}

func TestNativeRuleSetSourceLimit(t *testing.T) {
	cfg := &Config{Groups: []Group{{Name: "Routing", Target: TargetDirect}}}
	cfg.Defaults()
	for i := range 16 {
		id := fmt.Sprintf("list-%d", i)
		cfg.NativeRuleSets = append(cfg.NativeRuleSets, NativeRuleSet{ID: id, Name: id, Digest: nativeTestDigest})
		cfg.Groups[0].NativeRuleSets = append(cfg.Groups[0].NativeRuleSets, id)
	}
	require.NoError(t, cfg.Validate(), "16 sources must be accepted")
	cfg.NativeRuleSets = append(cfg.NativeRuleSets, NativeRuleSet{ID: "overflow", Name: "Overflow", Digest: nativeTestDigest})
	require.ErrorContains(t, cfg.Validate(), "at most 16 sources", "17 sources should hit the source limit")
}

func TestNativeRuleSetOrderedDiagnostics(t *testing.T) {
	const catalog = "http://lists.example/geosite.dat?token=redacted"
	cfg := &Config{
		GeoSiteURL: catalog,
		NativeRuleSets: []NativeRuleSet{
			{ID: "../bad", Name: "\xff", Digest: "bad", URL: "http://files.example/other?token=redacted", GeoSiteTags: "UPPER"},
			{ID: "../bad", Name: "Upload", Digest: nativeTestDigest},
			{ID: "shared", Name: " ", Digest: nativeTestDigest},
			{ID: "shared", Name: "GeoSite", Digest: nativeTestDigest, URL: catalog, GeoSiteTags: "github"},
			{ID: "shared", Name: "Upload", Digest: nativeTestDigest},
		},
		Groups: []Group{
			{Name: "Disabled", Target: TargetDirect, Disabled: true, NativeRuleSets: []string{"shared", "shared", "missing", "missing"}},
			{Name: "Invalid ID selection", Target: TargetDirect, NativeRuleSets: []string{"../bad", "shared"}},
			{Name: "One selection", Target: TargetDirect, NativeRuleSets: []string{"shared"}},
		},
	}
	cfg.Defaults()
	wantSources := slices.Clone(cfg.NativeRuleSets)
	wantGroups := slices.Clone(cfg.Groups)
	for i := range wantGroups {
		wantGroups[i].NativeRuleSets = slices.Clone(wantGroups[i].NativeRuleSets)
	}
	want := []string{
		"geosite_url: expected an HTTPS URL with a host and valid port, without credentials",
		"native_rule_sets[0].id: use up to 40 lowercase Latin letters, digits and hyphens, starting with a letter or digit",
		"native_rule_sets[0].name: use a nonempty UTF-8 name up to 64 characters",
		"native_rule_sets[0].digest: expected a lowercase SHA-256 digest",
		"native_rule_sets[0].url: GeoSite source URL must match geosite_url",
		"native_rule_sets[0].geosite_tags: invalid or duplicate GeoSite category",
		"native_rule_sets[0].url: expected an HTTPS URL with a host and valid port, without credentials",
		"native_rule_sets[1].id: use up to 40 lowercase Latin letters, digits and hyphens, starting with a letter or digit",
		"native_rule_sets[2].name: use a nonempty UTF-8 name up to 64 characters",
		`native_rule_sets[3].id: duplicate ID "shared"`,
		"native_rule_sets[3].url: expected an HTTPS URL with a host and valid port, without credentials",
		`native_rule_sets[4].id: duplicate ID "shared"`,
		`groups[0].native_rule_sets[1]: duplicate native rule set ID "shared"`,
		"groups[0].native_rule_sets[2]: unknown native rule set ID",
		"groups[0].native_rule_sets[3]: unknown native rule set ID",
		"groups[0].native_rule_sets: only one GeoSite selection per group",
		"groups[1].native_rule_sets[0]: unknown native rule set ID",
		"groups[1].native_rule_sets: only one GeoSite selection per group",
	}
	for range 2 {
		assertNativeRuleSetDiagnostics(t, cfg, want...)
		require.Equal(t, catalog, cfg.GeoSiteURL, "validation changed the catalog")
		require.Equal(t, wantSources, cfg.NativeRuleSets, "validation changed native sources")
		require.Equal(t, wantGroups, cfg.Groups, "validation changed routing groups")
	}
}

func TestNativeRuleSetLimitDiagnosticPrecedence(t *testing.T) {
	cfg := &Config{Groups: []Group{
		{Name: "At limit", Target: TargetDirect},
		{Name: "Block", Target: TargetBlock},
		{Name: "Next group", Target: TargetDirect},
	}}
	cfg.Defaults()
	assertNativeRuleSetDiagnostics(t, cfg)
	for i := range 16 {
		id := fmt.Sprintf("source-%d", i)
		cfg.NativeRuleSets = append(cfg.NativeRuleSets, NativeRuleSet{ID: id, Name: "Upload", Digest: nativeTestDigest})
		cfg.Groups[0].NativeRuleSets = append(cfg.Groups[0].NativeRuleSets, id)
	}
	assertNativeRuleSetDiagnostics(t, cfg)

	cfg.Groups[0].NativeRuleSets = append(cfg.Groups[0].NativeRuleSets, "unknown")
	cfg.Groups[1].NativeRuleSets = slices.Clone(cfg.Groups[0].NativeRuleSets)
	cfg.Groups[2].NativeRuleSets = []string{"unknown"}
	assertNativeRuleSetDiagnostics(t, cfg,
		"groups[0].native_rule_sets: at most 16 references",
		"groups[1].native_rule_sets: only supported in ordinary Split routing groups",
		"groups[2].native_rule_sets[0]: unknown native rule set ID",
	)

	cfg.GeoSiteURL = "http://lists.example/geosite.dat"
	cfg.NativeRuleSets = append(cfg.NativeRuleSets, NativeRuleSet{})
	cfg.System.LogLevel = "unknown"
	assertNativeRuleSetDiagnostics(t, cfg,
		"geosite_url: expected an HTTPS URL with a host and valid port, without credentials",
		"native_rule_sets: at most 16 sources",
		"system.log_level: expected debug, info, warning, error or silent",
	)
}

func TestNativeRuleSetNameRuneBoundaries(t *testing.T) {
	id := strings.Repeat("x", 40)
	cfg := &Config{
		NativeRuleSets: []NativeRuleSet{{ID: id, Digest: nativeTestDigest}},
		Groups:         []Group{{Name: "Routes", Target: TargetDirect, NativeRuleSets: []string{id}}},
	}
	cfg.Defaults()
	cfg.NativeRuleSets[0].Name = strings.Repeat("\U0001f331", 64)
	assertNativeRuleSetDiagnostics(t, cfg)
	for _, name := range []string{
		strings.Repeat("x", 65),
		strings.Repeat("\U0001f331", 65),
		"\u2003",
	} {
		cfg.NativeRuleSets[0].Name = name
		assertNativeRuleSetDiagnostics(t, cfg, "native_rule_sets[0].name: use a nonempty UTF-8 name up to 64 characters")
	}
}

func assertNativeRuleSetDiagnostics(t *testing.T, cfg *Config, want ...string) {
	t.Helper()
	err := cfg.Validate()
	if len(want) == 0 {
		require.NoError(t, err)
		return
	}
	wantError := "invalid configuration:\n  " + strings.Join(want, "\n  ")
	require.EqualError(t, err, wantError)
}
