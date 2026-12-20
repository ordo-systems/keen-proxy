//go:build keenproxy_netns

package subscription

import (
	"net/netip"
	"os"
	"os/exec"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/platform/publicip"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The integration runner installs these routes on a dummy device in its own
// namespace. This checks only kernel route admission and opens no connections.
func TestNativeSRSEgressRoutes(t *testing.T) {
	egressDevice := func(address string, lan []string) (string, error) {
		endpoint, err := netip.ParseAddrPort(address)
		require.NoError(t, err, "parse fixture address")
		return publicip.EgressDevice(t.Context(), endpoint.Addr(), lan)
	}

	for _, tc := range []struct {
		name, address string
		lan           []string
		allow         bool
	}{
		{name: "router address", address: "192.0.2.2:443"},
		{name: "on-link host", address: "192.0.2.10:443"},
		{name: "routed through LAN", address: "203.0.113.2:443", lan: []string{"srswan"}},
		{name: "routed through WAN", address: "203.0.113.2:443", allow: true},
		{name: "IPv6 router address", address: "[2001:db8:1::2]:443"},
		{name: "IPv6 on-link host", address: "[2001:db8:1::10]:443"},
		{name: "IPv6 routed through WAN", address: "[2001:db8:2::2]:443", allow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := egressDevice(tc.address, tc.lan)
			if tc.allow {
				require.NoError(t, err, "route admission")
			} else {
				require.ErrorIs(t, err, publicip.ErrEgressNotAllowed, "route admission")
			}
		})
	}

	// A modem may use a device default with no gateway; an explicit
	// on-link route through the same device is still not an internet route.
	for _, args := range [][]string{
		{"route", "replace", "default", "dev", "srswan"},
		{"route", "add", "198.51.100.0/24", "dev", "srswan"},
	} {
		out, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput()
		require.NoError(t, err, "install fixture route: %s", out)
	}
	_, err := egressDevice("203.0.113.2:443", nil)
	require.NoError(t, err, "gatewayless default route")
	_, err = egressDevice("198.51.100.2:443", nil)
	require.ErrorIs(t, err, publicip.ErrEgressNotAllowed, "explicit on-link route")

	// Policy routing can send TCP through a different interface than an
	// address-only lookup. Verify the real socket is constrained before connect.
	for _, args := range [][]string{
		{"link", "add", "srslan", "type", "dummy"},
		{"addr", "add", "198.18.0.2/24", "dev", "srslan"},
		{"link", "set", "srslan", "up"},
		{"route", "add", "default", "via", "198.18.0.1", "dev", "srslan", "table", "101"},
		{"rule", "add", "pref", "100", "ipproto", "tcp", "dport", "443", "table", "101"},
	} {
		out, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput()
		require.NoError(t, err, "install policy fixture: %s", out)
	}
	out, err := exec.CommandContext(t.Context(), "ip", "route", "get", "203.0.113.2", "ipproto", "tcp", "dport", "443").CombinedOutput()
	require.NoError(t, err, "unbound TCP route is not the LAN fixture: %s", out)
	require.Contains(t, string(out), "dev srslan ", "unbound TCP route is not the LAN fixture")
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	require.NoError(t, err)
	file := os.NewFile(uintptr(fd), "egress-fixture")
	defer file.Close()
	raw, err := file.SyscallConn()
	require.NoError(t, err)
	require.NoError(t, bindFeedEgress(t.Context(), "203.0.113.2:443", []string{"srslan"}, raw))
	device, err := unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	require.NoError(t, err, "TCP socket is not confined to the WAN fixture")
	require.Equal(t, "srswan", device, "TCP socket is not confined to the WAN fixture")
}
