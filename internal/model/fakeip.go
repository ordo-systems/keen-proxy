package model

import (
	"maps"
	"slices"
	"strings"
)

// FakeIPNames returns sorted, unique exact DNS names from enabled manual
// groups. It does not change the suffix semantics of their routing entries.
func (c *Config) FakeIPNames() []string {
	return c.fakeIPNames(nil)
}

func (c *Config) fakeIPNames(add func(string, ...any)) []string {
	names := make(map[string]struct{})
	for i, g := range c.Groups {
		if !g.FakeIP || g.Disabled {
			continue
		}
		if g.Target == TargetBlock || g.Preset != nil || len(g.NativeRuleSets) != 0 || len(g.UDPPorts) != 0 || g.IsGeo() {
			if add != nil {
				add("groups[%d] %q fake_ip: only ordinary manual groups support FakeIP", i, g.Name)
			}
			continue
		}
		for raw := range g.ActiveEntries() {
			e, err := ParseEntry(raw)
			if err != nil || e.Kind != EntryDomain {
				continue // The ordinary entry validator handles parse errors.
			}
			value := entryValue(raw)
			if strings.HasPrefix(value, ".") || strings.Contains(value, "*") || !plainDNSName(e.Domain) {
				if add != nil {
					add("groups[%d] %q fake_ip: %q must be a plain domain name (no wildcard or leading dot)", i, g.Name, raw)
				}
				continue
			}
			names[e.Domain] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

func plainDNSName(name string) bool {
	if len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !singleDomainLabel.MatchString(label) {
			return false
		}
	}
	return true
}
