package model

import (
	"strings"
	"testing"
)

func TestLiteralInterfaceValidationLimits(t *testing.T) {
	const ingress = "\n  lan.interface: expected one interface name (use lan.additional_interfaces for more)"
	const exclusion = "\n  lan.additional_wans[0]: expected one non-loopback interface name"
	for _, tt := range []struct {
		name, literal, want string
		wan                 bool
	}{
		{name: "ingress_at_limit", literal: strings.Repeat("x", 15)},
		{name: "ingress_over_limit", literal: strings.Repeat("x", 16), want: ingress},
		{name: "wan_at_limit", literal: strings.Repeat("w", 127), wan: true},
		{name: "wan_over_limit", literal: strings.Repeat("w", 128), wan: true, want: exclusion},
		{name: "empty", want: ingress},
		{name: "dot", literal: ".", want: ingress},
		{name: "parent", literal: "..", want: ingress},
		{name: "leading_dash", literal: "-lan", want: ingress},
		{name: "trailing_plus", literal: "lan+", want: ingress},
		{name: "interior_punctuation", literal: "LAN-guest+2"},
		{name: "whitespace", literal: "lan guest", want: ingress},
		{name: "non_ascii", literal: "lan\u00e9", want: ingress},
		{name: "separator", literal: "lan/guest", want: ingress},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{}
			cfg.Defaults()
			if tt.wan {
				cfg.LAN.AdditionalWANs = []string{tt.literal}
			} else {
				cfg.LAN.Interface = tt.literal
			}
			assertGroupLANValidation(t, cfg.Validate(), tt.want)
			if tt.wan {
				if got := cfg.LAN.AdditionalWANs; len(got) != 1 || got[0] != tt.literal {
					t.Errorf("additional WAN names changed: %q, want [%q]", got, tt.literal)
				}
			} else if cfg.LAN.Interface != tt.literal {
				t.Errorf("ingress name changed: %q, want %q", cfg.LAN.Interface, tt.literal)
			}
		})
	}
}
