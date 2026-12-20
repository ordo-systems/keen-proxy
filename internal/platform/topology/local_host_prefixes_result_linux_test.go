package topology

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestLocalHostPrefixesKeepsOnlyLocalIPv4Hosts(t *testing.T) {
	local := func(prefix string) netlink.Route {
		return netlink.Route{Dst: testIPv4(prefix).IPNet, Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL}
	}
	main := local("198.51.100.1/32")
	main.Table = unix.RT_TABLE_MAIN
	broadcast := local("203.0.113.255/32")
	broadcast.Type = unix.RTN_BROADCAST
	ipv6 := local("2001:db8::1/128")
	ipv6.Family = netlink.FAMILY_V6
	got, err := LocalHostPrefixes([]netlink.Route{
		local("192.0.2.9/32"), main, local("192.0.2.0/24"), broadcast, ipv6,
		local("192.0.2.8/32"), local("192.0.2.9/32"),
	})
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.8/31")}
	require.NoError(t, err)
	assert.Equal(t, want, got, "local host prefixes")
}
