package compile

import "testing"

func TestDigestRuleSetFilenameClassification(t *testing.T) {
	const dnsDigest = "0123456789abcdef"
	const clientDigest = dnsDigest + dnsDigest + dnsDigest + dnsDigest
	for _, tt := range []struct {
		label, name string
		dns, client bool
	}{
		{"dns_digest", "dns-" + dnsDigest + ".json", true, false},
		{"client_digest", "clients-target-" + clientDigest + ".json", false, true},
		{"other_prefix", "notes-" + dnsDigest + ".json", false, false},
		{"other_suffix", "dns-" + dnsDigest + ".txt", false, false},
		{"short_digest", "dns-0123456789abcde.json", false, false},
		{"long_client_digest", "clients-target-" + clientDigest + "0.json", false, false},
		{"uppercase_digit", "dns-0123456789abcdeF.json", false, false},
		{"non_hex_digit", "dns-0123456789abcdeg.json", false, false},
	} {
		t.Run(tt.label, func(t *testing.T) {
			if got := IsDNSRuleSetFilename(tt.name); got != tt.dns {
				t.Errorf("DNS result for %q = %t, want %t", tt.name, got, tt.dns)
			}
			if got := IsPrunableClientRuleSetFilename(tt.name); got != tt.client {
				t.Errorf("client result for %q = %t, want %t", tt.name, got, tt.client)
			}
		})
	}
}
