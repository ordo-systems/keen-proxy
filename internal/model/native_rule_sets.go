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

func (c *Config) validateNativeRuleSets(add func(string, ...any)) {
	const invalidURL = "%s: expected an HTTPS URL with a host and valid port, without credentials"
	if c.GeoSiteURL != "" && !validNativeRuleSetURL(c.GeoSiteURL) {
		add(invalidURL, "geosite_url")
	}
	if len(c.NativeRuleSets) > MaxNativeRuleSets {
		add("native_rule_sets: at most %d sources", MaxNativeRuleSets)
		return
	}
	ids := make(map[string]bool, len(c.NativeRuleSets))
	geoSite := make(map[string]bool)
	for i, s := range c.NativeRuleSets {
		where := fmt.Sprintf("native_rule_sets[%d]", i)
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
			switch {
			case c.GeoSiteURL == "":
				add("%s.geosite_tags: GeoSite selection requires geosite_url", where)
			case s.URL == "":
				add("%s.url: GeoSite source URL required", where)
			case s.URL != c.GeoSiteURL:
				add("%s.url: GeoSite source URL must match geosite_url", where)
			}
			if err := ValidateGeoSiteTags(strings.Split(s.GeoSiteTags, ",")); err != nil {
				add("%s.geosite_tags: %v", where, err)
			}
		}
		if s.URL != "" && !validNativeRuleSetURL(s.URL) {
			add(invalidURL, where+".url")
		}
	}
	for i := range c.Groups {
		g := &c.Groups[i]
		if len(g.NativeRuleSets) == 0 {
			continue
		}
		where := fmt.Sprintf("groups[%d].native_rule_sets", i)
		if g.Target == TargetBlock || g.IsGeo() || len(g.UDPPorts) != 0 || (c.OpenWrtScope != nil && c.OpenWrtScope.Group == g.Name) {
			add("%s: only supported in ordinary Split routing groups", where)
			continue
		}
		if len(g.NativeRuleSets) > MaxNativeRuleSets {
			add("%s: at most %d references", where, MaxNativeRuleSets)
			continue
		}
		selections := 0
		for j, id := range g.NativeRuleSets {
			if geoSite[id] {
				selections++
			}
			if !ids[id] {
				add("%s[%d]: unknown native rule set ID", where, j)
			} else if slices.Contains(g.NativeRuleSets[:j], id) {
				add("%s[%d]: duplicate native rule set ID %q", where, j, id)
			}
		}
		if selections > 1 {
			add("%s: only one GeoSite selection per group", where)
		}
	}
}

// The fetch transport checks the destination on every dial and redirect.
func validNativeRuleSetURL(raw string) bool {
	u, _, err := ParseProbeURL(raw)
	return err == nil && u.Scheme == "https" && u.User == nil
}
