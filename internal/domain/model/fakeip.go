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

// FakeIPActive reports whether any enabled group reserves the synthetic FakeIP pool.
func (c *Config) FakeIPActive() bool {
	return c != nil && len(c.FakeIPNames()) != 0
}

func (c *Config) fakeIPNames(add func(string, ...any)) []string {
	names := make(map[string]struct{})
	for i, g := range c.Groups {
		if !g.FakeIP || g.Disabled {
			continue
		}
		if !g.supportsFakeIP() {
			if add != nil {
				add("groups[%d] %q fake_ip: only ordinary manual groups support FakeIP", i, g.Name)
			}
			continue
		}
		g.collectFakeIPNames(i, names, add)
	}
	return slices.Sorted(maps.Keys(names))
}

// Only ordinary manual routing groups may opt into FakeIP.
func (g Group) supportsFakeIP() bool {
	return g.Target != TargetBlock && g.Preset == nil && len(g.NativeRuleSets) == 0 && len(g.UDPPorts) == 0 && !g.IsGeo()
}

// collectFakeIPNames accepts exact domains, retaining input order for diagnostics.
func (g Group) collectFakeIPNames(index int, names map[string]struct{}, add func(string, ...any)) {
	for raw := range g.ActiveEntries() {
		e, err := ParseEntry(raw)
		if err != nil || e.Kind != EntryDomain {
			continue // The ordinary entry validator handles parse errors.
		}
		value := entryValue(raw)
		if strings.HasPrefix(value, ".") || strings.Contains(value, "*") || !plainDNSName(e.Domain) {
			if add != nil {
				add("groups[%d] %q fake_ip: %q must be a plain domain name (no wildcard or leading dot)", index, g.Name, raw)
			}
			continue
		}
		names[e.Domain] = struct{}{}
	}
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
