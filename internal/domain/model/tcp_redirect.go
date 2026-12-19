package model

import (
	"math"
	"net/netip"
)

// TCPRedirectLastPort returns the inclusive end of the ordinary TCP REDIRECT
// listener range. Its base is kept even when the range is capped at port 65535.
func TCPRedirectLastPort(base uint16) uint16 {
	return uint16(min(int(base)+31, math.MaxUint16))
}

func (i Intercept) usesTCPRedirectPort(port uint16) bool {
	return i.TCPPort != 0 && port >= i.TCPPort && port <= TCPRedirectLastPort(i.TCPPort)
}

// conflictsWithTCPRedirect checks an ordinary TCP socket against the IPv4
// wildcard redirect listeners. An IPv6-only address does not overlap them.
func (i Intercept) conflictsWithTCPRedirect(listen netip.AddrPort) bool {
	addr := listen.Addr().Unmap()
	return (addr.Is4() || addr == netip.IPv6Unspecified()) && i.usesTCPRedirectPort(listen.Port())
}
