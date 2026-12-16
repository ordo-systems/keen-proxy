package model

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func syntheticBypassRule() InterceptionBypass {
	return InterceptionBypass{
		Name: "test", Enabled: true, Protocols: []string{"tcp"},
		Sources: []string{"192.0.2.3"}, Destinations: []string{"203.0.113.0/24"},
	}
}

func TestBypassMatchesPreservesExpansionOrder(t *testing.T) {
	scoped := InterceptionBypass{
		Name: "guest", Enabled: true, Interface: "guest", Protocols: []string{"udp", "tcp"},
		Sources: []string{"192.0.2.10", "192.0.2.32/27"}, Destinations: []string{"198.51.100.1", "198.51.100.0/25"},
	}
	skipped := syntheticBypassRule()
	skipped.Enabled = false
	skipped.Destinations = []string{"198.18.0.1"}
	c := &Config{
		LAN:                LAN{Interface: "home", AdditionalInterfaces: []string{"guest"}},
		InterceptionBypass: []InterceptionBypass{scoped, skipped, syntheticBypassRule()},
	}
	want := []BypassMatch{
		{"guest", "udp", netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("198.51.100.1/32")},
		{"guest", "udp", netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("198.51.100.0/25")},
		{"guest", "udp", netip.MustParsePrefix("192.0.2.32/27"), netip.MustParsePrefix("198.51.100.1/32")},
		{"guest", "udp", netip.MustParsePrefix("192.0.2.32/27"), netip.MustParsePrefix("198.51.100.0/25")},
		{"guest", "tcp", netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("198.51.100.1/32")},
		{"guest", "tcp", netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("198.51.100.0/25")},
		{"guest", "tcp", netip.MustParsePrefix("192.0.2.32/27"), netip.MustParsePrefix("198.51.100.1/32")},
		{"guest", "tcp", netip.MustParsePrefix("192.0.2.32/27"), netip.MustParsePrefix("198.51.100.0/25")},
		{"", "tcp", netip.MustParsePrefix("192.0.2.3/32"), netip.MustParsePrefix("203.0.113.0/24")},
	}
	if got, err := c.BypassMatches(true); err != nil || !slices.Equal(got, want) {
		t.Fatalf("BypassMatches(true) = %v, %v; want %v", got, err, want)
	}

	c.InterceptionBypass[1].Enabled = true
	got, err := c.BypassMatches(false)
	if err != nil || len(got) != 10 || got[8] != (BypassMatch{"", "tcp", netip.MustParsePrefix("192.0.2.3/32"), netip.MustParsePrefix("198.18.0.1/32")}) {
		t.Fatalf("inactive FakeIP must leave its range available: got %v, %v", got, err)
	}
}

func TestBypassMatchesNilWhenNoRuleEmitsMatches(t *testing.T) {
	disabled := syntheticBypassRule()
	disabled.Enabled = false
	for _, rules := range [][]InterceptionBypass{nil, {}, {disabled}} {
		c := &Config{InterceptionBypass: rules}
		if got, err := c.BypassMatches(false); got != nil || err != nil {
			t.Errorf("BypassMatches(false) for %#v = %#v, %v; want nil, nil", rules, got, err)
		}
	}
}

func TestBypassMatchesFirstDiagnostic(t *testing.T) {
	const invalidProtocols = "[1].protocols must contain tcp, udp or both without duplicates"
	for _, tt := range []struct {
		name   string
		change func(*InterceptionBypass)
		want   string
		fakeIP bool
	}{
		{"name before interface", func(r *InterceptionBypass) { r.Name, r.Interface = " \t", "outside" }, "[1].name is required", false},
		{"unconfigured interface before protocols", func(r *InterceptionBypass) { r.Interface, r.Protocols = "outside", nil }, "[1].interface must be a configured LAN interface", false},
		{"configured unsafe interface", func(r *InterceptionBypass) { r.Interface = "unsafe+" }, "[1].interface must be a configured LAN interface", false},
		{"missing protocols", func(r *InterceptionBypass) { r.Protocols = nil }, invalidProtocols, false},
		{"too many protocols", func(r *InterceptionBypass) { r.Protocols = []string{"udp", "tcp", "icmp"} }, invalidProtocols, false},
		{"duplicate protocols before unknown values", func(r *InterceptionBypass) { r.Protocols = []string{"icmp", "icmp"} }, invalidProtocols, false},
		{"invalid protocol before missing sources", func(r *InterceptionBypass) { r.Protocols, r.Sources = []string{"udp", "icmp"}, nil }, "[1].protocols: expected tcp or udp", false},
		{"missing sources", func(r *InterceptionBypass) { r.Sources = nil }, "[1] requires sources and destinations", false},
		{"missing destinations", func(r *InterceptionBypass) { r.Destinations = nil }, "[1] requires sources and destinations", false},
		{"disabled source before destination", func(r *InterceptionBypass) {
			r.Enabled, r.Sources, r.Destinations = false, []string{"192.0.2.1/24"}, []string{"::1"}
		}, `[1].sources: expected IPv4 address or network with prefix length 1–32, got "192.0.2.1/24"`, false},
		{"disabled malformed destination", func(r *InterceptionBypass) {
			r.Enabled, r.Destinations = false, []string{"::1"}
		}, `[1].destinations: expected IPv4 address or network with prefix length 1–32, got "::1"`, false},
		{"destination syntax before FakeIP conflict", func(r *InterceptionBypass) {
			r.Destinations = []string{"198.18.0.1", "::1"}
		}, `[1].destinations: expected IPv4 address or network with prefix length 1–32, got "::1"`, false},
		{"first FakeIP conflict", func(r *InterceptionBypass) {
			r.Destinations = []string{"203.0.113.0/24", "198.19.0.0/16", "198.18.0.1"}
		}, "[1].destinations: reserved FakeIP range overlaps a protected destination (198.19.0.0/16)", true},
		{"FakeIP conflict at first destination", func(r *InterceptionBypass) {
			r.Destinations = []string{"198.16.0.0/12", "203.0.113.0/24"}
		}, "[1].destinations: reserved FakeIP range overlaps a protected destination (198.16.0.0/12)", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rule := syntheticBypassRule()
			tt.change(&rule)
			c := &Config{
				LAN:                LAN{Interface: "home", AdditionalInterfaces: []string{"unsafe+"}},
				InterceptionBypass: []InterceptionBypass{syntheticBypassRule(), rule},
			}
			got, err := c.BypassMatches(true)
			if got != nil || err == nil || err.Error() != tt.want || errors.Is(err, ErrFakeIPPoolConflict) != tt.fakeIP {
				t.Fatalf("BypassMatches(true) = %v, %v; want nil, %q (FakeIP error: %v)", got, err, tt.want, tt.fakeIP)
			}
		})
	}
}

func TestBypassMatchesBudgetIncludesDisabledRules(t *testing.T) {
	disabled := syntheticBypassRule()
	disabled.Enabled = false
	disabled.Protocols = []string{"tcp", "udp"}
	disabled.Sources = slices.Repeat([]string{"192.0.2.3"}, 255)
	disabled.Destinations = []string{"203.0.113.1", "203.0.113.2"}
	active := syntheticBypassRule()
	active.Protocols = []string{"tcp", "udp"}
	active.Destinations = []string{"203.0.113.3", "203.0.113.4"}
	c := &Config{InterceptionBypass: []InterceptionBypass{disabled, active}}
	if got, err := c.BypassMatches(false); len(got) != 4 || err != nil {
		t.Fatalf("exactly 1024 combinations: len(matches) = %d, err = %v; want 4, nil", len(got), err)
	}

	invalid := syntheticBypassRule()
	invalid.Sources = []string{"not-an-address"}
	c.InterceptionBypass = append(c.InterceptionBypass, invalid)
	got, err := c.BypassMatches(false)
	const want = "[2] exceeds the limit of 1024 source/destination/protocol combinations"
	if got != nil || err == nil || err.Error() != want {
		t.Fatalf("1025 combinations: BypassMatches(false) = %v, %v; want nil, %q", got, err, want)
	}
}
