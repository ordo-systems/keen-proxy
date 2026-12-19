package model

import "testing"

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
			if start != tt.start || end != tt.end {
				t.Errorf("ParseUDPPortRange(%q) endpoints = (%d, %d), want (%d, %d)", tt.raw, start, end, tt.start, tt.end)
			}
			if tt.diagnostic == "" {
				if err != nil {
					t.Errorf("ParseUDPPortRange(%q) error = %v, want nil", tt.raw, err)
				}
			} else if err == nil || err.Error() != tt.diagnostic {
				t.Errorf("ParseUDPPortRange(%q) error = %v, want %q", tt.raw, err, tt.diagnostic)
			}
		})
	}
}
