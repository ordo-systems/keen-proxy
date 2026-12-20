package compile

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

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
			assert.Equal(t, tt.dns, IsDNSRuleSetFilename(tt.name), "DNS result for %q", tt.name)
			assert.Equal(t, tt.client, IsPrunableClientRuleSetFilename(tt.name), "client result for %q", tt.name)
		})
	}
}
