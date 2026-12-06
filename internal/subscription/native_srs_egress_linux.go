package subscription

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// checkNativeSRSEgress runs before connect, for the numeric IP chosen by dialFeed.
// A public-looking address can still belong to the router or an on-link network.
func checkNativeSRSEgress(ctx context.Context, address string, lan []string) error {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil {
		return errFeedDestination
	}
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return errFeedDestination
	}
	defer h.Close()
	if err := h.SetSocketTimeout(time.Second); err != nil {
		return errFeedDestination
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	target := net.IP(endpoint.Addr().AsSlice())
	routes, err := h.RouteGet(target)
	if err != nil || len(routes) != 1 {
		return errFeedDestination
	}
	route := routes[0]
	if route.Type != unix.RTN_UNICAST || route.LinkIndex <= 0 {
		return errFeedDestination
	}
	link, err := h.LinkByIndex(route.LinkIndex)
	if err != nil || slices.Contains(lan, link.Attrs().Name) {
		return errFeedDestination
	}
	addrs, err := h.AddrList(link, netlink.FAMILY_ALL)
	if err != nil || !nativeSRSOutsidePeers(target, addrs) {
		return errFeedDestination
	}
	if route.Gw == nil && route.Via == nil && link.Attrs().Flags&net.FlagPointToPoint == 0 {
		// A gatewayless modem can use a device default route. Distinguish it
		// from an on-link subnet using the matched FIB entry, not the cached
		// per-destination route. Older kernels that cannot prove it fail closed.
		fib, err := h.RouteGetWithOptions(target, &netlink.RouteGetOptions{FIBMatch: true})
		if err != nil || len(fib) != 1 || fib[0].Type != unix.RTN_UNICAST || fib[0].LinkIndex != route.LinkIndex {
			return errFeedDestination
		}
		if dst := fib[0].Dst; dst != nil {
			if ones, bits := dst.Mask.Size(); ones != 0 || bits == 0 {
				return errFeedDestination
			}
		}
	}
	return ctx.Err()
}

func nativeSRSOutsidePeers(target net.IP, addrs []netlink.Addr) bool {
	for _, addr := range addrs {
		if addr.IPNet != nil && addr.IPNet.Contains(target) || addr.Peer != nil && addr.Peer.Contains(target) {
			return false
		}
	}
	return true
}
