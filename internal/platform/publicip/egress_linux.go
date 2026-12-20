package publicip

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// BindEgressAddress validates the route for a numeric host:port endpoint and
// binds the raw socket to the approved egress device before connect.
func BindEgressAddress(ctx context.Context, address string, lan []string, raw syscall.RawConn) error {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil {
		return &EgressError{Stage: "invalid_endpoint"}
	}
	return BindEgress(ctx, endpoint.Addr(), lan, raw)
}

// BindEgress validates the route for a numeric IP and constrains the socket to
// the approved egress device before connect.
func BindEgress(ctx context.Context, addr netip.Addr, lan []string, raw syscall.RawConn) error {
	device, err := EgressDevice(ctx, addr, lan)
	if err != nil {
		return err
	}
	return BindSocketToDevice(raw, device)
}

// BindSocketToDevice binds a raw socket to a named Linux network device.
func BindSocketToDevice(raw syscall.RawConn, device string) error {
	if raw == nil || device == "" {
		return &EgressError{Stage: "bind_device_invalid", Device: device}
	}
	var bindErr error
	if err := raw.Control(func(fd uintptr) {
		bindErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device)
	}); err != nil {
		return &EgressError{Stage: "bind_device", Device: device, Cause: err}
	} else if bindErr != nil {
		return &EgressError{Stage: "bind_device", Device: device, Cause: bindErr}
	}
	return nil
}

// VerifySocketDevice checks that a raw socket is bound to the expected Linux
// network device via SO_BINDTODEVICE.
func VerifySocketDevice(raw syscall.RawConn, device string) error {
	if raw == nil || device == "" {
		return &EgressError{Stage: "verify_device_invalid", Device: device}
	}
	var got string
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		got, sockErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	}); err != nil {
		return &EgressError{Stage: "verify_device", Device: device, Cause: err}
	} else if sockErr != nil {
		return &EgressError{Stage: "verify_device", Device: device, Cause: sockErr}
	}
	if strings.TrimRight(got, "\x00") != device {
		return &EgressError{Stage: "verify_device_mismatch", Device: device}
	}
	return nil
}

// EgressDevice checks the Linux route for a numeric IP and returns the approved
// WAN egress interface name. It rejects router-owned addresses, LAN interfaces,
// peer/on-link interface prefixes, and non-default gatewayless routes.
func EgressDevice(ctx context.Context, addr netip.Addr, lan []string) (string, error) {
	if !addr.IsValid() || addr.Zone() != "" {
		return "", &EgressError{Stage: "invalid_addr", Family: addrFamily(addr)}
	}
	addr = addr.Unmap()
	family := addrFamily(addr)
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return "", &EgressError{Stage: "netlink_handle", Family: family, Cause: err}
	}
	defer h.Close()
	if err := h.SetSocketTimeout(time.Second); err != nil {
		return "", &EgressError{Stage: "netlink_timeout", Family: family, Cause: err}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	target := net.IP(addr.AsSlice())
	routes, err := h.RouteGet(target)
	if err != nil {
		return "", &EgressError{Stage: "route_get", Family: family, Cause: err}
	}
	if len(routes) != 1 {
		return "", &EgressError{Stage: "route_count", Family: family, Routes: len(routes)}
	}
	route := routes[0]
	if route.Type != unix.RTN_UNICAST {
		return "", &EgressError{Stage: "route_type", Family: family, RouteType: route.Type}
	}
	if route.LinkIndex <= 0 {
		return "", &EgressError{Stage: "route_no_link", Family: family}
	}
	link, err := h.LinkByIndex(route.LinkIndex)
	if err != nil {
		return "", &EgressError{Stage: "link_by_index", Family: family, Cause: err}
	}
	device := link.Attrs().Name
	if slices.Contains(lan, device) {
		return "", &EgressError{Stage: "lan_interface", Family: family, Device: device}
	}
	addrs, err := h.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return "", &EgressError{Stage: "addr_list", Family: family, Device: device, Cause: err}
	}
	if !outsidePeers(target, addrs) {
		return "", &EgressError{Stage: "outside_peers", Family: family, Device: device}
	}
	if route.Gw == nil && route.Via == nil && link.Attrs().Flags&net.FlagPointToPoint == 0 {
		// A gatewayless modem can use a device default route. Distinguish it
		// from an on-link subnet using the matched FIB entry, not the cached
		// per-destination route. Older kernels that cannot prove it fail closed.
		fib, err := h.RouteGetWithOptions(target, &netlink.RouteGetOptions{FIBMatch: true})
		if err != nil {
			return "", &EgressError{Stage: "fib_match", Family: family, Device: device, Cause: err}
		}
		if len(fib) != 1 {
			return "", &EgressError{Stage: "fib_match_count", Family: family, Device: device, Routes: len(fib)}
		}
		if fib[0].Type != unix.RTN_UNICAST || fib[0].LinkIndex != route.LinkIndex {
			return "", &EgressError{Stage: "fib_match_route", Family: family, Device: device, RouteType: fib[0].Type}
		}
		if dst := fib[0].Dst; dst != nil {
			if ones, bits := dst.Mask.Size(); ones != 0 || bits == 0 {
				return "", &EgressError{Stage: "fib_prefix", Family: family, Device: device}
			}
		}
	}
	return device, ctx.Err()
}

func outsidePeers(target net.IP, addrs []netlink.Addr) bool {
	for _, addr := range addrs {
		if addr.IPNet != nil && addr.IPNet.Contains(target) || addr.Peer != nil && addr.Peer.Contains(target) {
			return false
		}
	}
	return true
}
