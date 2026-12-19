package model

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/fakeip"
)

// ErrFakeIPPoolConflict prevents routing synthetic addresses as real hosts.
var ErrFakeIPPoolConflict = errors.New("reserved FakeIP range overlaps a protected destination")

// InterceptionBypass leaves matching application flows to the router.
type InterceptionBypass struct {
	Name         string   `yaml:"name" json:"name"`
	Enabled      bool     `yaml:"enabled" json:"enabled"`
	Interface    string   `yaml:"interface,omitempty" json:"interface,omitempty"`
	Sources      []string `yaml:"sources" json:"sources"`
	Destinations []string `yaml:"destinations" json:"destinations"`
	Protocols    []string `yaml:"protocols" json:"protocols"`
}

// BypassMatch is one validated return in a protocol-specific interception chain.
type BypassMatch struct {
	Interface, Protocol string
	Source, Destination netip.Prefix
}

// BypassMatches bounds the Cartesian product before expanding any rule, even
// on a single LAN where the multi-interface rule budget does not apply.
func (c *Config) BypassMatches(fakeIPActive bool) ([]BypassMatch, error) {
	if len(c.InterceptionBypass) == 0 {
		return nil, nil
	}
	interfaces := c.LAN.IngressInterfaces()
	const limit = 1024
	remaining := limit
	var matches []BypassMatch
	for i, r := range c.InterceptionBypass {
		if err := r.validateBypassShape(i, interfaces); err != nil {
			return nil, err
		}
		if len(r.Sources) > remaining/len(r.Destinations)/len(r.Protocols) {
			return nil, fmt.Errorf("[%d] exceeds the limit of %d source/destination/protocol combinations", i, limit)
		}
		remaining -= len(r.Sources) * len(r.Destinations) * len(r.Protocols)
		sources, destinations, err := r.bypassNetworks(i)
		if err != nil {
			return nil, err
		}
		if !r.Enabled {
			continue
		}
		if fakeIPActive {
			first := slices.IndexFunc(destinations, func(dst netip.Prefix) bool {
				return dst.Overlaps(fakeip.Prefix)
			})
			if first >= 0 {
				return nil, fmt.Errorf("[%d].destinations: %w (%s)", i, ErrFakeIPPoolConflict, destinations[first])
			}
		}
		matches = r.appendBypassMatches(matches, sources, destinations)
	}
	return matches, nil
}

// validateBypassShape checks metadata and nonempty axes before bounding expansion.
func (r InterceptionBypass) validateBypassShape(i int, interfaces []string) error {
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("[%d].name is required", i)
	}
	if r.Interface != "" && (!validIngressName(r.Interface) || !slices.Contains(interfaces, r.Interface)) {
		return fmt.Errorf("[%d].interface must be a configured LAN interface", i)
	}
	if err := validateBypassProtocols(i, r.Protocols); err != nil {
		return err
	}
	if len(r.Sources) == 0 || len(r.Destinations) == 0 {
		return fmt.Errorf("[%d] requires sources and destinations", i)
	}
	return nil
}

func validateBypassProtocols(i int, protocols []string) error {
	if len(protocols) == 0 || len(protocols) > 2 || slices.Contains(protocols[1:], protocols[0]) {
		return fmt.Errorf("[%d].protocols must contain tcp, udp or both without duplicates", i)
	}
	for _, proto := range protocols {
		if proto != "tcp" && proto != "udp" {
			return fmt.Errorf("[%d].protocols: expected tcp or udp", i)
		}
	}
	return nil
}

// bypassNetworks validates both axes even for disabled rules.
func (r InterceptionBypass) bypassNetworks(i int) ([]netip.Prefix, []netip.Prefix, error) {
	sources, err := bypassPrefixes(r.Sources)
	if err != nil {
		return nil, nil, fmt.Errorf("[%d].sources: %w", i, err)
	}
	destinations, err := bypassPrefixes(r.Destinations)
	if err != nil {
		return nil, nil, fmt.Errorf("[%d].destinations: %w", i, err)
	}
	return sources, destinations, nil
}

func (r InterceptionBypass) appendBypassMatches(matches []BypassMatch, sources, destinations []netip.Prefix) []BypassMatch {
	for _, proto := range r.Protocols {
		for _, src := range sources {
			for _, dst := range destinations {
				matches = append(matches, BypassMatch{r.Interface, proto, src, dst})
			}
		}
	}
	return matches
}

// ScopedBypassCount counts returns emitted once for a specific LAN, not per source policy.
func ScopedBypassCount(matches []BypassMatch, mode InterceptMode) int {
	n := 0
	for _, m := range matches {
		if m.Interface != "" && (m.Protocol == "tcp" || mode == InterceptTProxy) {
			n++
		}
	}
	return n
}

func bypassPrefixes(values []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, v := range values {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			addr, _ := netip.ParseAddr(v)
			p = netip.PrefixFrom(addr, 32)
		}
		if !p.Addr().Is4() || p.Bits() < 1 || p != p.Masked() {
			return nil, fmt.Errorf("expected IPv4 address or network with prefix length 1–32, got %q", v)
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, nil
}
