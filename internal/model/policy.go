package model

import (
	"iter"
	"slices"
)

// NDMSProfile selects a router policy by opaque ID. Without AllGroups, only
// groups that reference the profile are used.
type NDMSProfile struct {
	ID        string `yaml:"id" json:"id"`
	AllGroups bool   `yaml:"all_groups,omitempty" json:"all_groups,omitempty"`
}

// NDMSRoutingProfiles presents both the current and legacy config formats.
func (c *Config) NDMSRoutingProfiles() iter.Seq[NDMSProfile] {
	if c.NDMSPolicy != "" && len(c.NDMSProfiles) == 0 {
		return func(yield func(NDMSProfile) bool) {
			yield(NDMSProfile{ID: c.NDMSPolicy, AllGroups: true})
		}
	}
	return slices.Values(c.NDMSProfiles)
}

// NDMSProfileParticipates checks assigned groups even when they are disabled:
// disabling a group does not remove a client's participation setting.
func (c *Config) NDMSProfileParticipates(p NDMSProfile) bool {
	return p.AllGroups || slices.ContainsFunc(c.Groups, func(g Group) bool {
		return g.MatchesNDMSProfile(p)
	})
}

// Group routes domain/address entries and native rule sets, or IP-database
// selectors, to one target. Countries come from country databases and
// Categories from category databases; Except negates their union.
type Group struct {
	Disabled bool    `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	Preset   *Preset `yaml:"preset,omitempty" json:"preset,omitempty"`
	Name     string  `yaml:"name" json:"name"`
	Target   string  `yaml:"target" json:"target"` // connection or subscription ID, direct, or block
	// SubscriptionMember pins this preset to an exact member of Target across refreshes.
	SubscriptionMember string   `yaml:"subscription_member,omitempty" json:"subscription_member,omitempty"`
	Entries            []string `yaml:"entries,omitempty" json:"entries"`
	// FakeIP opts active plain domains into exact DNS question name synthesis.
	FakeIP     bool     `yaml:"fake_ip,omitempty" json:"fake_ip,omitempty"`
	UDPPorts   []string `yaml:"udp_ports,omitempty" json:"udp_ports,omitempty"`   // Exclusive destination-port selector.
	Countries  []string `yaml:"countries,omitempty" json:"countries,omitempty"`   // uppercase ISO country codes
	Categories []string `yaml:"categories,omitempty" json:"categories,omitempty"` // uppercase category labels
	Except     bool     `yaml:"except,omitempty" json:"except,omitempty"`
	// NDMSProfiles limits which scoped profiles use this group. It has no
	// effect on global blocks or on ordinary client and network split routing.
	NDMSProfiles []string `yaml:"ndms_profiles,omitempty" json:"ndms_profiles,omitempty"`

	// NativeRuleSets references reusable binary sources by ID for Split routing.
	NativeRuleSets []string `yaml:"native_rule_sets,omitempty" json:"native_rule_sets,omitempty"`

	// Disabled selectors retain their configured values and preset membership.
	// Sets are value-based, so reordering rules cannot change activation state.
	DisabledEntries    []string `yaml:"disabled_entries,omitempty" json:"disabled_entries,omitempty"`
	DisabledCountries  []string `yaml:"disabled_countries,omitempty" json:"disabled_countries,omitempty"`
	DisabledCategories []string `yaml:"disabled_categories,omitempty" json:"disabled_categories,omitempty"`
}

// IsGeo reports whether the group matches IP-database selectors rather than entries.
func (g Group) IsGeo() bool { return len(g.Countries) > 0 || len(g.Categories) > 0 }

// MatchesNDMSProfile reports whether a non-block group applies to the profile.
func (g Group) MatchesNDMSProfile(p NDMSProfile) bool {
	return g.Target != TargetBlock && (p.AllGroups || slices.Contains(g.NDMSProfiles, p.ID))
}
