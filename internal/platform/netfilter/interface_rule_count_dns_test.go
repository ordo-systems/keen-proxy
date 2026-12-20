package netfilter

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestInterfaceRuleCountDNSIngress(t *testing.T) {
	for _, tt := range []struct {
		name       string
		interfaces []string
		scoped     bool
		want       int
	}{
		{"unscoped", []string{"family", "work"}, false, 24},
		{"scope on a client ingress", []string{"family", "work"}, true, 31},
		{"scope off the client ingress list", []string{"family"}, true, 27},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := testScopePlan()
			p.Interfaces, p.BlockEncryptedDNS, p.DNSPort = tt.interfaces, true, 853
			if !tt.scoped {
				p.OpenWrtScope = nil
			}
			assert.Equal(t, tt.want, p.InterfaceRuleCount())
			rendered := strings.Count(p.Render(), " -i ")
			if tt.scoped {
				rendered += 2 // The listener's TCP and UDP direct-access rejects have no ingress match.
			}
			assert.Equal(t, tt.want, rendered, "rendered budgeted rules")
		})
	}
}
