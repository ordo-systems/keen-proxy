package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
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
	if err != nil {
		t.Fatal(err)
	}
	portable, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	fromYAML, err := Parse(portable)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var fromJSON Config
	if err := json.Unmarshal(raw, &fromJSON); err != nil {
		t.Fatal(err)
	}
	if err := fromJSON.Validate(); err != nil {
		t.Fatal(err)
	}
	want := []NativeRuleSet{
		{ID: "uploaded", Name: "Uploaded list", Digest: nativeTestDigest},
		{ID: "remote", Name: "Remote list", Digest: nativeTestDigest, URL: "https://files.example:443/list.srs?q=v"},
	}
	for _, c := range []*Config{cfg, cfg.Clone(), fromYAML, &fromJSON} {
		if !slices.Equal(c.NativeRuleSets, want) || !slices.Equal(c.Groups[0].NativeRuleSets, []string{"uploaded", "remote"}) ||
			!slices.Equal(c.Groups[1].NativeRuleSets, []string{"uploaded"}) {
			t.Fatalf("round trip lost native sources or group references: %+v, %+v", c.NativeRuleSets, c.Groups)
		}
	}
}

func TestNativeRuleSetsDoNotExpandLegacyConfig(t *testing.T) {
	cfg, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatal(err)
	}
	rawYAML, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	rawJSON, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"native_rule_sets", "geosite_url"} {
		if bytes.Contains(rawYAML, []byte(field)) || bytes.Contains(rawJSON, []byte(field)) {
			t.Fatalf("an old configuration must not acquire an empty %s field", field)
		}
	}
}

func TestGeoSiteCatalogConfig(t *testing.T) {
	const catalog = "https://lists.example/geosite.dat?token=private-token"
	base := &Config{GeoSiteURL: catalog}
	base.Defaults()
	if err := base.Validate(); err != nil {
		t.Fatalf("catalog alone should be valid: %v", err)
	}
	base.NativeRuleSets = []NativeRuleSet{{ID: "selection", Name: "Selection", Digest: nativeTestDigest, URL: catalog, GeoSiteTags: "github"}}
	base.Groups = []Group{{Name: "Routes", Target: TargetDirect, NativeRuleSets: []string{"selection"}}}
	if err := base.Validate(); err != nil {
		t.Fatalf("selection with matching catalog should be valid: %v", err)
	}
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
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private-token") {
				t.Fatalf("validation = %v; want a safe %q error", err, tc.want)
			}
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
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private-token") {
				t.Fatalf("validation = %v; want a safe %q error", err, tc.want)
			}
		})
	}

	// The model checks syntax; the fetch transport owns destination policy.
	base.NativeRuleSets[0].URL = "https://127.0.0.1/list.srs"
	if err := base.Validate(); err != nil {
		t.Fatalf("URL syntax check must not enforce fetch destination policy: %v", err)
	}
}

func TestNativeRuleSetSourceLimit(t *testing.T) {
	cfg := &Config{Groups: []Group{{Name: "Routing", Target: TargetDirect}}}
	cfg.Defaults()
	for i := range 16 {
		id := fmt.Sprintf("list-%d", i)
		cfg.NativeRuleSets = append(cfg.NativeRuleSets, NativeRuleSet{ID: id, Name: id, Digest: nativeTestDigest})
		cfg.Groups[0].NativeRuleSets = append(cfg.Groups[0].NativeRuleSets, id)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("16 sources must be accepted: %v", err)
	}
	cfg.NativeRuleSets = append(cfg.NativeRuleSets, NativeRuleSet{ID: "overflow", Name: "Overflow", Digest: nativeTestDigest})
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "at most 16 sources") {
		t.Fatalf("17 sources = %v; want a source limit error", err)
	}
}
