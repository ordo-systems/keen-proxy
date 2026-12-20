package netfilter

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDNSGuard(t *testing.T) {
	p := Plan{Interfaces: []string{"br0", "wg-home"}, BlockEncryptedDNS: true}
	raw := p.Render()
	require.Equal(t, 8, strings.Count(raw, "-A "+ChainDNSGuard+" "), "rendered:\n%s", raw)
	for _, iface := range p.Interfaces {
		for _, proto := range []string{"tcp", "udp"} {
			prefix := "-A " + ChainDNSGuard + " -i " + iface + " -p " + proto
			for _, match := range []string{"--dport 853", "-m conntrack --ctdir ORIGINAL --ctorigdstport 853"} {
				assert.Contains(t, raw, prefix+" "+match+" -j REJECT\n", "missing %s %s rule:\n%s", prefix, match, raw)
			}
		}
	}
	p.BlockEncryptedDNS = false
	require.NotContains(t, p.Render(), "--dport 853", "guard enabled by default")
}
