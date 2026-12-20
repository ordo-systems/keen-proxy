package topology

import (
	"errors"
	"net"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestIngressSelectionRetainsOrderedDecisions(t *testing.T) {
	addrUnavailable := errors.New("synthetic address read failure")
	check := func(t *testing.T, got IngressSelection, interfaces []string, skipped []IngressSkip) {
		t.Helper()
		require.NotNil(t, got.Interfaces, "ingress = %+v", got)
		if len(interfaces) == 0 {
			require.Empty(t, got.Interfaces, "ingress = %+v", got)
		} else {
			require.Equal(t, interfaces, got.Interfaces, "ingress = %+v", got)
		}
		if len(skipped) == 0 {
			require.Empty(t, got.Skipped, "ingress = %+v", got)
		} else {
			require.Equal(t, skipped, got.Skipped, "ingress = %+v", got)
		}
	}

	t.Run("configured order and first skip reason", func(t *testing.T) {
		links := []netlink.Link{
			testLink("bridge", 5, "br-work", 0), testLink("device", 3, "provider", 0),
			testLink("bridge", 4, "br-read", 0), testLink("bridge", 2, "br-home", 0),
		}
		lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"provider", "br-read", "missing", "br-work"}}
		addrs := map[int][]netlink.Addr{
			2: {testIPv4("192.0.2.1/24")}, 3: {testIPv4("198.51.100.1/24")},
			4: {testIPv4("203.0.113.1/24")}, 5: {testIPv4("192.0.2.2/24")},
		}
		addrErr := map[int]error{3: addrUnavailable, 4: addrUnavailable}
		protected := map[string]string{"provider": "configured WAN interface"}
		got := SelectIngress(links, addrs, addrErr, lan, protected, false)
		check(t, got, []string{"br-home", "br-work"}, []IngressSkip{
			{Interface: "provider", Reason: "configured WAN interface"},
			{Interface: "br-read", Reason: "IPv4 address unavailable: synthetic address read failure"},
			{Interface: "missing", Reason: "interface is missing"},
		})
		got.Interfaces[1] = "changed"
		assert.Equal(t, []string{"provider", "br-read", "missing", "br-work"}, []string(lan.AdditionalInterfaces), "selection aliases LAN configuration")
	})

	t.Run("first rejection wins even with legacy loopback enabled", func(t *testing.T) {
		loop := testLink("device", 7, "loop-other", 0)
		loop.Attrs().Flags = net.FlagLoopback
		links := []netlink.Link{loop, testLink("bridge", 8, "read-failed", 0)}
		lan := model.LAN{Interface: "missing-protected", AdditionalInterfaces: []string{"read-failed", "loop-other"}}
		addrs := map[int][]netlink.Addr{7: {testIPv4("127.0.0.1/8")}}
		protected := map[string]string{"missing-protected": "provider veto"}
		check(t, SelectIngress(links, addrs, map[int]error{8: addrUnavailable}, lan, protected, true), nil, []IngressSkip{
			{Interface: "missing-protected", Reason: "provider veto"},
			{Interface: "read-failed", Reason: "IPv4 address unavailable: synthetic address read failure"},
			{Interface: "loop-other", Reason: "loopback interface"},
		})
	})

	t.Run("legacy loopback and address read order", func(t *testing.T) {
		loop := testLink("device", 1, "lo", 0)
		loop.Attrs().Flags = net.FlagLoopback
		links := []netlink.Link{loop}
		lan := model.LAN{Interface: "lo"}
		addrs := map[int][]netlink.Addr{1: {testIPv4("127.0.0.1/8")}}
		addrErr := map[int]error{1: addrUnavailable}
		check(t, SelectIngress(links, addrs, addrErr, lan, nil, false), nil,
			[]IngressSkip{{Interface: "lo", Reason: "loopback interface"}})
		check(t, SelectIngress(links, addrs, addrErr, lan, nil, true), nil,
			[]IngressSkip{{Interface: "lo", Reason: "IPv4 address unavailable: synthetic address read failure"}})
		check(t, SelectIngress(links, addrs, nil, lan, nil, true), []string{"lo"}, nil)
	})

	t.Run("unusable addresses do not hide usable IPv4", func(t *testing.T) {
		links := []netlink.Link{testLink("bridge", 2, "br-home", 0), testLink("bridge", 3, "br-work", 0)}
		lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-work"}}
		unusable := []netlink.Addr{
			{}, {IPNet: &net.IPNet{IP: net.IP{1, 2, 3}}},
			testIPv4("2001:db8::1/64"), testIPv4("0.0.0.0/32"), testIPv4("224.0.0.1/32"),
		}
		addrs := map[int][]netlink.Addr{
			2: unusable,
			3: append(slices.Clone(unusable), testIPv4("198.51.100.1/24")),
		}
		check(t, SelectIngress(links, addrs, nil, lan, nil, false), []string{"br-work"},
			[]IngressSkip{{Interface: "br-home", Reason: "no IPv4 address"}})
	})

	t.Run("last attributes win for repeated name", func(t *testing.T) {
		loop := testLink("device", 7, "br-home", 0)
		loop.Attrs().Flags = net.FlagLoopback
		numbered := testLink("bridge", 8, "br-home", 0)
		addrs := map[int][]netlink.Addr{8: {testIPv4("192.0.2.1/24")}}
		lan := model.LAN{Interface: "br-home"}
		check(t, SelectIngress([]netlink.Link{loop, numbered}, addrs, nil, lan, nil, false), []string{"br-home"}, nil)
		check(t, SelectIngress([]netlink.Link{numbered, loop}, addrs, nil, lan, nil, false), nil,
			[]IngressSkip{{Interface: "br-home", Reason: "loopback interface"}})
	})
}
