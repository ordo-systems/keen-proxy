package model

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// MaxNativeRuleSets bounds the number of sources configurable on one router.
const MaxNativeRuleSets = 16

var nativeRuleSetDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// NativeRuleSet identifies an immutable binary SRS revision. A URL is absent
// for uploads. Groups can attach the same source by ID.
type NativeRuleSet struct {
	ID     string `yaml:"id" json:"id"`
	Name   string `yaml:"name" json:"name"`
	Digest string `yaml:"digest" json:"digest"`
	URL    string `yaml:"url,omitempty" json:"url,omitempty"`
	// GeoSiteTags is a comma-separated selection from the GeoSite database at URL.
	// The digest still references the last verified compiled SRS.
	GeoSiteTags string `yaml:"geosite_tags,omitempty" json:"geosite_tags,omitempty"`
}

// NativeRuleSetDir keeps original SRS assets alongside persistent configuration,
// independently of the rebuildable rule-set directory.
func NativeRuleSetDir(configPath string) string {
	return configPath + ".native-srs"
}

// NativeRuleSetPath locates the local binary for a validated content digest.
func NativeRuleSetPath(dir, digest string) string {
	return filepath.Join(dir, digest+".srs")
}

// validateNativeRuleSets reports catalog and source diagnostics before attachments.
func (c *Config) validateNativeRuleSets(add func(string, ...any)) {
	validateOptionalNativeRuleSetURL(c.GeoSiteURL, "geosite_url", add)
	if len(c.NativeRuleSets) > MaxNativeRuleSets {
		add("native_rule_sets: at most %d sources", MaxNativeRuleSets)
		return
	}
	ids := make(map[string]bool, len(c.NativeRuleSets))
	geoSite := make(map[string]bool)
	for i, s := range c.NativeRuleSets {
		s.validateSource(fmt.Sprintf("native_rule_sets[%d]", i), c.GeoSiteURL, ids, geoSite, add)
	}
	for i := range c.Groups {
		c.Groups[i].validateNativeRuleSetAttachments(i, c.OpenWrtScope, ids, geoSite, add)
	}
}

// validateSource records valid IDs and independently tracks every GeoSite ID
// so attachment diagnostics can still count selections from invalid sources.
func (s NativeRuleSet) validateSource(where, catalogURL string, ids, geoSite map[string]bool, add func(string, ...any)) {
	switch {
	case !resourceID.MatchString(s.ID):
		add("%s.id: use up to 40 lowercase Latin letters, digits and hyphens, starting with a letter or digit", where)
	case ids[s.ID]:
		add("%s.id: duplicate ID %q", where, s.ID)
	default:
		ids[s.ID] = true
	}
	if len(s.Name) > 64*utf8.UTFMax || !utf8.ValidString(s.Name) || utf8.RuneCountInString(s.Name) > 64 || strings.TrimSpace(s.Name) == "" {
		add("%s.name: use a nonempty UTF-8 name up to 64 characters", where)
	}
	if !nativeRuleSetDigest.MatchString(s.Digest) {
		add("%s.digest: expected a lowercase SHA-256 digest", where)
	}
	if s.GeoSiteTags != "" {
		geoSite[s.ID] = true
		s.validateGeoSiteSelection(where, catalogURL, add)
	}
	validateOptionalNativeRuleSetURL(s.URL, where+".url", add)
}

// validateGeoSiteSelection checks both provenance and tags for a configured selection.
func (s NativeRuleSet) validateGeoSiteSelection(where, catalogURL string, add func(string, ...any)) {
	switch {
	case catalogURL == "":
		add("%s.geosite_tags: GeoSite selection requires geosite_url", where)
	case s.URL == "":
		add("%s.url: GeoSite source URL required", where)
	case s.URL != catalogURL:
		add("%s.url: GeoSite source URL must match geosite_url", where)
	}
	if err := ValidateGeoSiteTags(strings.Split(s.GeoSiteTags, ",")); err != nil {
		add("%s.geosite_tags: %v", where, err)
	}
}

// validateNativeRuleSetAttachments checks group eligibility before resolving
// individual references, even for disabled groups.
func (g *Group) validateNativeRuleSetAttachments(index int, scope *OpenWrtScope, ids, geoSite map[string]bool, add func(string, ...any)) {
	if len(g.NativeRuleSets) == 0 {
		return
	}
	where := fmt.Sprintf("groups[%d].native_rule_sets", index)
	if g.Target == TargetBlock || g.IsGeo() || len(g.UDPPorts) != 0 || (scope != nil && scope.Group == g.Name) {
		add("%s: only supported in ordinary Split routing groups", where)
		return
	}
	if len(g.NativeRuleSets) > MaxNativeRuleSets {
		add("%s: at most %d references", where, MaxNativeRuleSets)
		return
	}
	validateNativeRuleSetReferences(where, g.NativeRuleSets, ids, geoSite, add)
}

// Count GeoSite occurrences before checking validity, including repeat references.
func validateNativeRuleSetReferences(where string, refs []string, ids, geoSite map[string]bool, add func(string, ...any)) {
	selections := 0
	for j, id := range refs {
		if geoSite[id] {
			selections++
		}
		if !ids[id] {
			add("%s[%d]: unknown native rule set ID", where, j)
		} else if slices.Contains(refs[:j], id) {
			add("%s[%d]: duplicate native rule set ID %q", where, j, id)
		}
	}
	if selections > 1 {
		add("%s: only one GeoSite selection per group", where)
	}
}

// The fetch transport checks the destination on every dial and redirect.
func validateOptionalNativeRuleSetURL(raw, where string, add func(string, ...any)) {
	if raw == "" {
		return
	}
	u, _, err := ParseProbeURL(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		add("%s: expected an HTTPS URL with a host and valid port, without credentials", where)
	}
}
