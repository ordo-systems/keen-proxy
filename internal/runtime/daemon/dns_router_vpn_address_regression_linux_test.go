package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestDialDNSRouterVPNRejectsUnsupportedAddress(t *testing.T) {
	const device = "vpn-test"
	const want = `DNS interface "vpn-test" is not a verified outbound VPN`
	for _, tc := range []struct {
		name, address string
	}{
		{name: "absent"},
		{name: "broadcast", address: "255.255.255.255:853"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A non-network label keeps regressions from attempting an actual dial.
			conn, err := dialDNSRouterVPN(t.Context(), "", tc.address, device, model.LAN{})
			require.True(t, conn == nil, "dialDNSRouterVPN(%q) conn: %T", tc.address, conn)
			require.EqualError(t, err, want, "dialDNSRouterVPN(%q)", tc.address)
		})
	}
}
