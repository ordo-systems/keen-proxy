package netfilter

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestNFTBatchDNSGuardOnOrdinaryListener(t *testing.T) {
	p := Plan{
		Mode:              model.InterceptRedirect,
		Interfaces:        []string{"lan-b", "lan-a"},
		DNSPort:           5354,
		BlockEncryptedDNS: true,
	}
	batch, err := p.NFTBatch()
	require.NoError(t, err)
	const first = `iifname "lan-b" tcp dport 853 reject with icmp type port-unreachable
iifname "lan-b" meta l4proto tcp ct direction original ct original proto-dst 853 reject with icmp type port-unreachable
iifname "lan-b" udp dport 853 reject with icmp type port-unreachable
iifname "lan-b" meta l4proto udp ct direction original ct original proto-dst 853 reject with icmp type port-unreachable
`
	rules := first + strings.ReplaceAll(first, "lan-b", "lan-a")
	for _, tt := range []struct{ name, hook string }{
		{"dns_guard_input", "{ type filter hook input priority -5; policy accept; }\n"},
		{"dns_guard_forward", "{ type filter hook forward priority -6; policy accept; }\n"},
	} {
		assert.Equal(t, tt.hook+rules, nftTestChain(t, batch, tt.name), "%s rendered", tt.name)
	}
}
