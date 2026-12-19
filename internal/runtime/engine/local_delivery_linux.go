//go:build linux

package engine

import (
	"errors"
	"net/netip"
	"time"

	mdnetlink "github.com/mdlayher/netlink"
	"github.com/sagernet/sing-box/log"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const localDeliveryNetlinkGroups = unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE |
	unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR

type routeListFilteredIter func(family int, filter *netlink.Route, filterMask uint64, f func(netlink.Route) bool) error

func newPlatformLocalDelivery(logger log.ContextLogger) *localDeliveryTracker {
	return newLocalDeliveryTracker(logger, loadPlatformLocalDelivery, watchLinuxLocalDelivery)
}

func loadPlatformLocalDelivery() (*localDeliverySnapshot, error) {
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	if err := h.SetSocketTimeout(time.Second); err != nil {
		return nil, err
	}
	return loadLocalDeliveryFromRoutes(h.RouteListFilteredIter)
}

// loadLocalDeliveryFromRoutes snapshots normal kernel local delivery from
// RT_TABLE_LOCAL (table 255) only. Policy routing tables such as the TPROXY
// service table (which maps 0.0.0.0/0 and ::/0 locally for interception) are
// deliberately excluded.
func loadLocalDeliveryFromRoutes(list routeListFilteredIter) (*localDeliverySnapshot, error) {
	var prefixes []netip.Prefix
	filter := netlink.Route{Table: unix.RT_TABLE_LOCAL}
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		err := list(family, &filter, netlink.RT_FILTER_TABLE, func(route netlink.Route) bool {
			if prefix, ok := localDeliveryRoutePrefix(route, family); ok {
				prefixes = append(prefixes, prefix)
			}
			return true
		})
		if err != nil {
			if family == netlink.FAMILY_V6 && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPROTONOSUPPORT)) {
				continue
			}
			return nil, err
		}
	}
	return newLocalDeliverySnapshot(prefixes)
}

func localDeliveryRoutePrefix(route netlink.Route, family int) (netip.Prefix, bool) {
	if route.Table != unix.RT_TABLE_LOCAL {
		return netip.Prefix{}, false
	}
	switch route.Type {
	case unix.RTN_LOCAL, unix.RTN_BROADCAST, unix.RTN_ANYCAST:
	default:
		return netip.Prefix{}, false
	}
	if route.Dst == nil {
		switch family {
		case netlink.FAMILY_V4:
			return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
		case netlink.FAMILY_V6:
			return netip.PrefixFrom(netip.IPv6Unspecified(), 0), true
		default:
			return netip.Prefix{}, false
		}
	}
	ip, ok := netip.AddrFromSlice(route.Dst.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ip = ip.Unmap()
	ones, bits := route.Dst.Mask.Size()
	if bits == 0 {
		return netip.Prefix{}, false
	}
	if bits == 128 && ip.Is4() {
		ones -= 96
	}
	if ones < 0 || ones > ip.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(ip, ones).Masked(), true
}

func watchLinuxLocalDelivery(onChange, onLoss, onDead func()) (func(), <-chan error, error) {
	conn, err := mdnetlink.Dial(unix.NETLINK_ROUTE, &mdnetlink.Config{Groups: localDeliveryNetlinkGroups})
	if err != nil {
		return nil, nil, err
	}
	done := make(chan error, 1)
	go func() {
		defer close(done)
		defer conn.Close()
		err := receiveLocalDeliveryChanges(conn.Receive, onChange, onLoss)
		// Synchronously mark this subscription dead before returning so no
		// in-flight or queued reload can publish before a replacement watcher
		// is established.
		onDead()
		done <- err
	}()
	return func() {
		_ = conn.Close()
	}, done, nil
}

func receiveLocalDeliveryChanges(receive func() ([]mdnetlink.Message, error), onChange, onLoss func()) error {
	for {
		messages, err := receive()
		if errors.Is(err, unix.ENOBUFS) {
			onLoss()
			continue
		}
		if err != nil {
			return err
		}
		for _, msg := range messages {
			if isLocalDeliveryChange(msg) {
				onChange()
				break
			}
		}
	}
}

// isLocalDeliveryChange reports whether a netlink route/address event can
// affect RT_TABLE_LOCAL. struct rtmsg places rtm_table at byte offset 4 on
// every Linux architecture, and RT_TABLE_LOCAL (255) fits in uint8.
func isLocalDeliveryChange(msg mdnetlink.Message) bool {
	switch msg.Header.Type {
	case unix.RTM_NEWADDR, unix.RTM_DELADDR:
		return true
	case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
		return len(msg.Data) >= unix.SizeofRtMsg && msg.Data[4] == unix.RT_TABLE_LOCAL
	default:
		return false
	}
}
