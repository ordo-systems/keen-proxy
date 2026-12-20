package compile

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/require"
)

func TestInterceptionBypass(t *testing.T) {
	cfg, err := model.Parse([]byte(`
lan: {interface: br0}
intercept: {mode: tproxy}
networks: [{cidr: 192.168.7.0/24, mode: split}]
interception_bypass:
  - {name: Directory, enabled: true, interface: br0, sources: [192.168.7.10], destinations: [203.0.113.0/28], protocols: [tcp]}
  - {name: Voice, enabled: true, sources: [192.168.7.11, 192.168.7.12], destinations: [203.0.113.50], protocols: [udp]}
  - {name: Disabled, enabled: false, sources: [192.168.7.13], destinations: [203.0.113.51], protocols: [tcp, udp]}
`))
	require.NoError(t, err)
	raw, err := cfg.Marshal()
	require.NoError(t, err)
	cfg, err = model.Parse(raw)
	require.NoError(t, err)
	out, err := Compile(Input{Config: cfg})
	require.NoError(t, err)
	ipt := out.Plan.Render()
	nft, err := out.Plan.NFTBatch()
	require.NoError(t, err)
	for _, tt := range []struct{ script, match, action string }{
		{ipt, netfilter.ChainTCP + " -i br0 -s 192.168.7.10/32 -d 203.0.113.0/28 -j RETURN", netfilter.ChainTCP + " -i br0 -s 192.168.7.0/24 -p tcp -j REDIRECT"},
		{nft, `tcp_redirect iifname "br0" ip saddr 192.168.7.10/32 ip daddr 203.0.113.0/28 return`, "meta l4proto tcp redirect"},
		{ipt, netfilter.ChainUDP + " -s 192.168.7.11/32 -d 203.0.113.50/32 -j RETURN", "-j TPROXY"},
		{nft, "udp_tproxy ip saddr 192.168.7.12/32 ip daddr 203.0.113.50/32 return", "meta l4proto udp tproxy"},
	} {
		i := strings.Index(tt.script, tt.match)
		actionIdx := strings.Index(tt.script, tt.action)
		require.GreaterOrEqual(t, i, 0, "expected return %q before %q:\n%s", tt.match, tt.action, tt.script)
		require.Less(t, i, actionIdx, "expected return %q before %q:\n%s", tt.match, tt.action, tt.script)
		require.Equal(t, 3, strings.Count(tt.script, "203.0.113."), "expected only three paired returns including %q before %q:\n%s", tt.match, tt.action, tt.script)
	}
}
