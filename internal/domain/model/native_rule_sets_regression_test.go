package model

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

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
		if cfg.GeoSiteURL != catalog || !slices.Equal(cfg.NativeRuleSets, wantSources) || !reflect.DeepEqual(cfg.Groups, wantGroups) {
			t.Fatal("validation changed the catalog, native sources, or their routing groups")
		}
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
		if err != nil {
			t.Fatalf("Validate() = %v; want success", err)
		}
		return
	}
	wantError := "invalid configuration:\n  " + strings.Join(want, "\n  ")
	if err == nil || err.Error() != wantError {
		t.Fatalf("Validate() = %v\nwant %s", err, wantError)
	}
}
