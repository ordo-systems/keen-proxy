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
		return ErrEgressNotAllowed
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
		return ErrEgressNotAllowed
	}
	var bindErr error
	if err := raw.Control(func(fd uintptr) {
		bindErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device)
	}); err != nil || bindErr != nil {
		return ErrEgressNotAllowed
	}
	return nil
}

// VerifySocketDevice checks that a raw socket is bound to the expected Linux
// network device via SO_BINDTODEVICE.
func VerifySocketDevice(raw syscall.RawConn, device string) error {
	if raw == nil || device == "" {
		return ErrEgressNotAllowed
	}
	var got string
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		got, sockErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	}); err != nil || sockErr != nil {
		return ErrEgressNotAllowed
	}
	if strings.TrimRight(got, "\x00") != device {
		return ErrEgressNotAllowed
	}
	return nil
}

// EgressDevice checks the Linux route for a numeric IP and returns the approved
// WAN egress interface name. It rejects router-owned addresses, LAN interfaces,
// peer/on-link interface prefixes, and non-default gatewayless routes.
func EgressDevice(ctx context.Context, addr netip.Addr, lan []string) (string, error) {
	if !addr.IsValid() || addr.Zone() != "" {
		return "", ErrEgressNotAllowed
	}
	addr = addr.Unmap()
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return "", ErrEgressNotAllowed
	}
	defer h.Close()
	if err := h.SetSocketTimeout(time.Second); err != nil {
		return "", ErrEgressNotAllowed
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	target := net.IP(addr.AsSlice())
	routes, err := h.RouteGet(target)
	if err != nil || len(routes) != 1 {
		return "", ErrEgressNotAllowed
	}
	route := routes[0]
	if route.Type != unix.RTN_UNICAST || route.LinkIndex <= 0 {
		return "", ErrEgressNotAllowed
	}
	link, err := h.LinkByIndex(route.LinkIndex)
	if err != nil || slices.Contains(lan, link.Attrs().Name) {
		return "", ErrEgressNotAllowed
	}
	addrs, err := h.AddrList(link, netlink.FAMILY_ALL)
	if err != nil || !outsidePeers(target, addrs) {
		return "", ErrEgressNotAllowed
	}
	if route.Gw == nil && route.Via == nil && link.Attrs().Flags&net.FlagPointToPoint == 0 {
		// A gatewayless modem can use a device default route. Distinguish it
		// from an on-link subnet using the matched FIB entry, not the cached
		// per-destination route. Older kernels that cannot prove it fail closed.
		fib, err := h.RouteGetWithOptions(target, &netlink.RouteGetOptions{FIBMatch: true})
		if err != nil || len(fib) != 1 || fib[0].Type != unix.RTN_UNICAST || fib[0].LinkIndex != route.LinkIndex {
			return "", ErrEgressNotAllowed
		}
		if dst := fib[0].Dst; dst != nil {
			if ones, bits := dst.Mask.Size(); ones != 0 || bits == 0 {
				return "", ErrEgressNotAllowed
			}
		}
	}
	return link.Attrs().Name, ctx.Err()
}

func outsidePeers(target net.IP, addrs []netlink.Addr) bool {
	for _, addr := range addrs {
		if addr.IPNet != nil && addr.IPNet.Contains(target) || addr.Peer != nil && addr.Peer.Contains(target) {
			return false
		}
	}
	return true
}
