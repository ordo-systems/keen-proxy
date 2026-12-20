package compile

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestCompileFirewallBackend(t *testing.T) {
	for _, tt := range []struct {
		name, raw, backend string
	}{
		{name: "omitted", raw: "schema_version: 1", backend: "iptables"},
		{name: "empty", raw: `firewall: {backend: ""}`, backend: "iptables"},
		{name: "legacy", raw: "firewall: {backend: iptables}", backend: "iptables"},
		{name: "native", raw: "firewall: {backend: nftables}", backend: "nftables"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := model.Parse([]byte(tt.raw))
			require.NoError(t, err)
			out, err := Compile(Input{Config: cfg})
			require.NoError(t, err)
			require.Equal(t, tt.backend, out.Plan.Backend, "plan backend")
		})
	}
}
