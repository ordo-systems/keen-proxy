package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseUDPPortRange(t *testing.T) {
	for _, tc := range []struct {
		raw        string
		start, end uint16
	}{
		{"1", 1, 1}, {"65535", 65535, 65535}, {"03478", 3478, 3478},
		{" 50000 - 50100 ", 50000, 50100}, {"50000-50000", 50000, 50000},
		{"1-52", 1, 52}, {"54-442", 54, 442}, {"444-65535", 444, 65535},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			start, end, err := ParseUDPPortRange(tc.raw)
			require.NoError(t, err)
			require.Equal(t, tc.start, start)
			require.Equal(t, tc.end, end)
		})
	}
	for _, raw := range []string{"", "0", "65536", "-1", "+1", "3.5", "1e3", "1_000", "1 00", "\u0661", "10-9", "2-", "2-3-4", "1:2", "1,2", "53", "443", "1-53", "53-55", "52-54", "442-444", "1-65535"} {
		t.Run("invalid/"+raw, func(t *testing.T) {
			_, _, err := ParseUDPPortRange(raw)
			require.Error(t, err, "accepted invalid selector %q", raw)
		})
	}
}

func TestUDPPortGroupValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mode   InterceptMode
		change func(*Group)
		want   string
	}{
		{"valid", InterceptTProxy, nil, ""},
		{"redirect", InterceptRedirect, nil, "requires TPROXY"},
		{"disabled redirect", InterceptRedirect, func(g *Group) { g.Disabled = true }, ""},
		{"disabled invalid", InterceptRedirect, func(g *Group) { g.Disabled = true; g.UDPPorts[1] = "53" }, "udp_ports[1]"},
		{"ordinary redirect", InterceptRedirect, func(g *Group) { g.UDPPorts = nil; g.Entries = []string{"example.org"} }, ""},
		{"domain", InterceptTProxy, func(g *Group) { g.Entries = []string{"example.org"} }, "separate group"},
		{"CIDR", InterceptTProxy, func(g *Group) { g.Entries = []string{"192.0.2.0/24"} }, "separate group"},
		{"country", InterceptTProxy, func(g *Group) { g.Countries = []string{"US"} }, "separate group"},
		{"category", InterceptTProxy, func(g *Group) { g.Categories = []string{"TEST"} }, "separate group"},
		{"preset", InterceptTProxy, func(g *Group) { g.Preset = &Preset{ID: "test"} }, "separate group"},
		{"except", InterceptTProxy, func(g *Group) { g.Except = true }, "except requires"},
		{"block", InterceptTProxy, func(g *Group) { g.Target = TargetBlock }, "global blocking"},
		{"missing target", InterceptTProxy, func(g *Group) { g.Target = "missing" }, "missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Config{Groups: []Group{{Name: "game", Target: TargetDirect, UDPPorts: []string{"3478", "50000-50100"}}}}
			c.Defaults()
			c.Intercept.Mode = tc.mode
			if tc.change != nil {
				tc.change(&c.Groups[0])
			}
			err := c.Validate()
			if tc.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.want)
			}
		})
	}
}

func TestUDPPortRangeContractRegression(t *testing.T) {
	const invalid = "expected a port or ascending range within 1-65535"
	const reserved = "UDP ports 53 and 443 are reserved by interception policy"
	for _, tt := range []struct {
		name       string
		raw        string
		start, end uint16
		diagnostic string
	}{
		{"trimmed_decimal_singleton", "\t\u20030001\r\n", 1, 1, ""},
		{"trimmed_inclusive_upper_bound", "65534 - \u00a065535\t", 65534, 65535, ""},
		{"equal_unreserved_endpoints", "54-54", 54, 54, ""},
		{"below_dns", "1-52", 1, 52, ""},
		{"between_dns_and_quic", "54-442", 54, 442, ""},
		{"above_quic", "444-65535", 444, 65535, ""},
		{"zero_lower_bound", "0-52", 0, 0, invalid},
		{"zero_upper_bound", "1-0", 0, 0, invalid},
		{"left_overflow", "65536-65535", 0, 0, invalid},
		{"right_overflow", "65535-65536", 0, 0, invalid},
		{"overflow_before_reserved_check", "53-65536", 0, 0, invalid},
		{"descending_range", "442-54", 0, 0, invalid},
		{"blank_singleton", "\t\u2003", 0, 0, invalid},
		{"missing_left_endpoint", "-443", 0, 0, invalid},
		{"missing_right_endpoint", "53-", 0, 0, invalid},
		{"extra_separator", "53-54-55", 0, 0, invalid},
		{"interior_whitespace", "4 43", 0, 0, invalid},
		{"ends_at_dns", "1-53", 0, 0, reserved},
		{"starts_at_dns", "53-54", 0, 0, reserved},
		{"spans_dns", "52-54", 0, 0, reserved},
		{"ends_at_quic", "54-443", 0, 0, reserved},
		{"starts_at_quic", "443-444", 0, 0, reserved},
		{"spans_quic", "442-444", 0, 0, reserved},
	} {
		t.Run(tt.name, func(t *testing.T) {
			start, end, err := ParseUDPPortRange(tt.raw)
			assert.Equal(t, tt.start, start, "ParseUDPPortRange(%q) start", tt.raw)
			assert.Equal(t, tt.end, end, "ParseUDPPortRange(%q) end", tt.raw)
			if tt.diagnostic == "" {
				assert.NoError(t, err, "ParseUDPPortRange(%q)", tt.raw)
			} else {
				assert.EqualError(t, err, tt.diagnostic, "ParseUDPPortRange(%q)", tt.raw)
			}
		})
	}
}
