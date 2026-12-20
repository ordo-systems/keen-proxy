//go:build linux

package engine

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	mdnetlink "github.com/mdlayher/netlink"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func mustIPNet(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	_, ipNet, err := net.ParseCIDR(cidr)
	require.NoError(t, err, "ParseCIDR(%q)", cidr)
	return ipNet
}

func TestLoadLocalDeliveryFromRoutes(t *testing.T) {
	v4Routes := []netlink.Route{
		{Dst: mustIPNet(t, "192.168.77.1/32"), Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL},
		{Dst: mustIPNet(t, "192.168.77.255/32"), Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_BROADCAST},
		{Dst: mustIPNet(t, "203.0.113.77/32"), Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL},
		{Dst: mustIPNet(t, "10.99.0.0/24"), Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL},
		// TPROXY policy routing table local default must NEVER classify transit as local.
		{Dst: nil, Table: 100, Type: unix.RTN_LOCAL},
		{Dst: mustIPNet(t, "0.0.0.0/0"), Table: 100, Type: unix.RTN_LOCAL},
		// Main table unicast route must not classify remote destinations as local.
		{Dst: mustIPNet(t, "198.51.100.0/24"), Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST},
		// Non-local route types in RT_TABLE_LOCAL (if any) must be ignored.
		{Dst: mustIPNet(t, "198.51.100.2/32"), Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_UNICAST},
	}
	v6Routes := []netlink.Route{
		{Dst: mustIPNet(t, "2001:db8::1/128"), Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL},
		{Dst: mustIPNet(t, "2001:db8:99::/64"), Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL},
		{Dst: mustIPNet(t, "2001:db8::/128"), Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_ANYCAST},
		// TPROXY IPv6 policy table local default must NEVER classify transit as local.
		{Dst: nil, Table: 100, Type: unix.RTN_LOCAL},
		{Dst: mustIPNet(t, "::/0"), Table: 100, Type: unix.RTN_LOCAL},
	}

	snap, err := loadLocalDeliveryFromRoutes(func(family int, filter *netlink.Route, mask uint64, visit func(netlink.Route) bool) error {
		if assert.NotNil(t, filter, "unexpected filter=%+v mask=%#x", filter, mask) {
			assert.Equal(t, unix.RT_TABLE_LOCAL, filter.Table, "unexpected filter=%+v mask=%#x", filter, mask)
		}
		assert.Equal(t, uint64(netlink.RT_FILTER_TABLE), mask, "unexpected filter=%+v mask=%#x", filter, mask)
		var list []netlink.Route
		switch family {
		case netlink.FAMILY_V4:
			list = v4Routes
		case netlink.FAMILY_V6:
			list = v6Routes
		}
		for _, r := range list {
			if !visit(r) {
				break
			}
		}
		return nil
	})
	require.NoError(t, err, "loadLocalDeliveryFromRoutes")

	tests := []struct {
		addr string
		want bool
	}{
		{"192.168.77.1", true},
		{"192.168.77.255", true},
		{"203.0.113.77", true}, // local host route not attached as interface address
		{"10.99.0.42", true},   // local subnet route
		{"2001:db8::1", true},
		{"2001:db8:99::abcd", true},
		{"2001:db8::", true}, // anycast
		{"127.0.0.1", true},
		{"::1", true},
		{"255.255.255.255", true},
		{"198.51.100.2", false}, // transit destination on same port must remain allowed
		{"192.168.77.10", false},
		{"2001:db8:1::2", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			assert.Equal(t, tt.want, snap.receives(netip.MustParseAddr(tt.addr)), "receives(%s)", tt.addr)
		})
	}
}

func TestLoadLocalDeliveryFromRoutesIPv6DisabledAndErrors(t *testing.T) {
	t.Run("IPv6 EAFNOSUPPORT still succeeds for IPv4-only kernels", func(t *testing.T) {
		snap, err := loadLocalDeliveryFromRoutes(func(family int, _ *netlink.Route, _ uint64, visit func(netlink.Route) bool) error {
			if family == netlink.FAMILY_V6 {
				return unix.EAFNOSUPPORT
			}
			visit(netlink.Route{Dst: mustIPNet(t, "192.168.77.1/32"), Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL})
			return nil
		})
		require.NoError(t, err, "unexpected error when IPv6 is disabled")
		require.True(t, snap.receives(netip.MustParseAddr("192.168.77.1")), "unexpected classification on IPv4-only snapshot")
		require.False(t, snap.receives(netip.MustParseAddr("198.51.100.2")), "unexpected classification on IPv4-only snapshot")
	})

	t.Run("IPv4 error fails closed", func(t *testing.T) {
		_, err := loadLocalDeliveryFromRoutes(func(family int, _ *netlink.Route, _ uint64, _ func(netlink.Route) bool) error {
			return errors.New("netlink failed")
		})
		require.Error(t, err, "expected error on netlink failure")
	})
}

func TestIsLocalDeliveryChange(t *testing.T) {
	rtMsg := func(table uint8) []byte {
		data := make([]byte, unix.SizeofRtMsg)
		data[4] = table
		return data
	}
	tests := []struct {
		name string
		msg  mdnetlink.Message
		want bool
	}{
		{"new addr", mdnetlink.Message{Header: mdnetlink.Header{Type: unix.RTM_NEWADDR}}, true},
		{"del addr", mdnetlink.Message{Header: mdnetlink.Header{Type: unix.RTM_DELADDR}}, true},
		{"new local route", mdnetlink.Message{Header: mdnetlink.Header{Type: unix.RTM_NEWROUTE}, Data: rtMsg(unix.RT_TABLE_LOCAL)}, true},
		{"del local route", mdnetlink.Message{Header: mdnetlink.Header{Type: unix.RTM_DELROUTE}, Data: rtMsg(unix.RT_TABLE_LOCAL)}, true},
		{"main table route ignored", mdnetlink.Message{Header: mdnetlink.Header{Type: unix.RTM_NEWROUTE}, Data: rtMsg(unix.RT_TABLE_MAIN)}, false},
		{"tproxy table route ignored", mdnetlink.Message{Header: mdnetlink.Header{Type: unix.RTM_NEWROUTE}, Data: rtMsg(100)}, false},
		{"truncated rtmsg ignored", mdnetlink.Message{Header: mdnetlink.Header{Type: unix.RTM_NEWROUTE}, Data: []byte{0, 0, 0, 0}}, false},
		{"link event ignored", mdnetlink.Message{Header: mdnetlink.Header{Type: unix.RTM_NEWLINK}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isLocalDeliveryChange(tt.msg), "isLocalDeliveryChange")
		})
	}
}

func TestReceiveLocalDeliveryChanges(t *testing.T) {
	localRoute := make([]byte, unix.SizeofRtMsg)
	localRoute[4] = unix.RT_TABLE_LOCAL
	mainRoute := make([]byte, unix.SizeofRtMsg)
	mainRoute[4] = unix.RT_TABLE_MAIN

	batches := []struct {
		msgs []mdnetlink.Message
		err  error
	}{
		{err: unix.ENOBUFS},
		{msgs: []mdnetlink.Message{{Header: mdnetlink.Header{Type: unix.RTM_NEWROUTE}, Data: mainRoute}}},
		{msgs: []mdnetlink.Message{
			{Header: mdnetlink.Header{Type: unix.RTM_NEWROUTE}, Data: localRoute},
			{Header: mdnetlink.Header{Type: unix.RTM_NEWADDR}},
		}},
		{err: errors.New("closed")},
	}
	idx := 0
	changes := 0
	losses := 0
	err := receiveLocalDeliveryChanges(func() ([]mdnetlink.Message, error) {
		b := batches[idx]
		idx++
		return b.msgs, b.err
	}, func() {
		changes++
	}, func() {
		losses++
	})
	require.EqualError(t, err, "closed", "receiveLocalDeliveryChanges")
	require.Equal(t, 1, losses, "losses")
	require.Equal(t, 1, changes, "changes")
}
