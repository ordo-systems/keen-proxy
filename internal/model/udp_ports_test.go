package model

import (
	"strings"
	"testing"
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
			if start != tc.start || end != tc.end || err != nil {
				t.Fatalf("got %d-%d, %v; want %d-%d", start, end, err, tc.start, tc.end)
			}
		})
	}
	for _, raw := range []string{"", "0", "65536", "-1", "+1", "3.5", "1e3", "1_000", "1 00", "\u0661", "10-9", "2-", "2-3-4", "1:2", "1,2", "53", "443", "1-53", "53-55", "52-54", "442-444", "1-65535"} {
		t.Run("invalid/"+raw, func(t *testing.T) {
			if _, _, err := ParseUDPPortRange(raw); err == nil {
				t.Fatalf("accepted invalid selector %q", raw)
			}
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
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want %q", err, tc.want)
			}
		})
	}
}
