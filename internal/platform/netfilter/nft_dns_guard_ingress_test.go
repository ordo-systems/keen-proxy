package netfilter

import (
	"strings"
	"testing"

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
	if err != nil {
		t.Fatal(err)
	}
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
		if got, want := nftTestChain(t, batch, tt.name), tt.hook+rules; got != want {
			t.Errorf("%s rendered:\n%s\nwant:\n%s", tt.name, got, want)
		}
	}
}
