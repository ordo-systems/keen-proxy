package daemon

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// DNSRouterVPN reports positive evidence of an outbound WireGuard: a native,
// unenslaved link with an IPv4 default route (including a policy table).
// A name, tunnel-like device kind or WireGuard listen socket is not enough.
func DNSRouterVPN(device string) bool {
	return VerifiedDNSRouterVPN(device, model.LAN{})
}

// VerifiedDNSRouterVPN checks VPN topology and honors configured LAN and WAN roles.
func VerifiedDNSRouterVPN(device string, lan model.LAN) bool {
	h, err := dnsVPNNetlink()
	if err != nil {
		return false
	}
	defer h.Close()
	return dnsVPNIndex(h, device, lan) != 0
}

func knownNonDNSVPN(device string, lan model.LAN) bool {
	h, err := dnsVPNNetlink()
	if err != nil {
		return false
	}
	defer h.Close()
	link, err := h.LinkByName(device)
	return err == nil && !dnsVPNLink(link, device, lan)
}

func dnsVPNLink(link netlink.Link, device string, lan model.LAN) bool {
	attrs := link.Attrs()
	return link.Type() == "wireguard" && attrs.MasterIndex == 0 && attrs.Name == device &&
		!dnsVPNExcluded(lan, attrs.Name, attrs.AltNames)
}

func dnsVPNNetlink() (*netlink.Handle, error) {
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := h.SetSocketTimeout(time.Second); err != nil {
		h.Close()
		return nil, err
	}
	return h, nil
}

func dnsVPNIndex(h *netlink.Handle, device string, lan model.LAN) int {
	link, err := h.LinkByName(device)
	if err != nil || !dnsVPNLink(link, device, lan) {
		return 0
	}
	index := link.Attrs().Index
	filter := netlink.Route{Table: unix.RT_TABLE_UNSPEC, Type: unix.RTN_UNICAST, LinkIndex: index}
	var found bool
	err = h.RouteListFilteredIter(netlink.FAMILY_V4, &filter,
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_TYPE|netlink.RT_FILTER_OIF|netlink.RT_FILTER_DST, func(route netlink.Route) bool {
			found = true
			return false
		})
	if err != nil || !found {
		return 0
	}
	return index
}

// dialDNSRouterVPN checks current device identity and binds the actual socket.
// sing-box's general interface dialer intentionally skips binding for some
// special addresses; encrypted DNS must have no such escape hatch.
func dialDNSRouterVPN(ctx context.Context, network, address, device string, lan model.LAN) (net.Conn, error) {
	target, err := netip.ParseAddrPort(address)
	if err != nil || !target.Addr().Unmap().IsGlobalUnicast() || target.Addr().Zone() != "" {
		return nil, unavailableDNSVPN(device)
	}
	dialer := net.Dialer{ControlContext: func(ctx context.Context, _, _ string, raw syscall.RawConn) error {
		h, err := dnsVPNNetlink()
		if err != nil {
			return err
		}
		defer h.Close()
		index := dnsVPNIndex(h, device, lan)
		if index == 0 {
			return unavailableDNSVPN(device)
		}
		// Reject routes to the router itself, even if the resolver address is
		// assigned to the eligible link. Never accept a route on another device.
		routes, err := h.RouteGetWithOptions(net.IP(target.Addr().Unmap().AsSlice()), &netlink.RouteGetOptions{OifIndex: index})
		if err != nil || len(routes) != 1 || routes[0].Type != unix.RTN_UNICAST || routes[0].LinkIndex != index {
			return unavailableDNSVPN(device)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = unix.BindToDevice(int(fd), device)
		}); err != nil {
			return err
		}
		if bindErr != nil {
			return bindErr
		}
		link, err := h.LinkByName(device)
		if err != nil || link.Attrs().Index != index || !dnsVPNLink(link, device, lan) {
			return unavailableDNSVPN(device)
		}
		return nil
	}}
	return dialer.DialContext(ctx, network, address)
}
