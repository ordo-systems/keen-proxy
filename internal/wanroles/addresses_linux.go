package wanroles

import (
	"context"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// localAddresses samples all IPv4 identities in one netlink transaction.
// Interface.Addrs would repeat the full address dump for every link.
func localAddresses(ctx context.Context) map[int][]netip.Addr {
	if ctx.Err() != nil {
		return nil
	}
	timeout := 100 * time.Millisecond
	if deadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(deadline))
	}
	if timeout <= 0 {
		return nil
	}
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil
	}
	defer h.Close()
	if h.SetSocketTimeout(timeout) != nil {
		return nil
	}
	all, err := h.AddrList(nil, netlink.FAMILY_V4)
	if err != nil || ctx.Err() != nil {
		return nil
	}
	out := make(map[int][]netip.Addr)
	for _, addr := range all {
		if addr.IPNet == nil {
			continue
		}
		if ip, ok := netip.AddrFromSlice(addr.IP); ok && usableIPv4(ip.Unmap()) {
			out[addr.LinkIndex] = append(out[addr.LinkIndex], ip.Unmap())
		}
	}
	return out
}
