package engine

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/platform/publicip"
)

func TestSubscriptionEgressRegistryRejectsLocalDestination(t *testing.T) {
	e := &Engine{}
	t.Cleanup(func() { e.Close() })
	_, err := e.Apply([]byte(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"subscription-egress","tag":"guard"}]
	}`))
	require.NoError(t, err)
	out, ctx, ok := e.Outbound("guard")
	require.True(t, ok, "missing subscription egress")
	dst := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 443)
	for _, network := range []string{"tcp", "udp"} {
		conn, err := out.DialContext(ctx, network, dst)
		if conn != nil {
			conn.Close()
		}
		assert.ErrorIs(t, err, errSubscriptionDestination, "%s loopback: want the destination policy error", network)
	}
	packets, err := out.ListenPacket(ctx, dst)
	if packets != nil {
		packets.Close()
	}
	assert.ErrorIs(t, err, errSubscriptionDestination, "packet listener loopback: want the destination policy error")
}

func TestSubscriptionEgressChecksEveryResolvedDial(t *testing.T) {
	privateIP := netip.MustParseAddr("192.168.1.2")
	public := M.SocksaddrFrom(netip.MustParseAddr("8.8.8.8"), 443)
	dns := &subscriptionDNS{ips: []netip.Addr{privateIP, public.Addr}}
	ctx := service.ContextWith[adapter.DNSRouter](t.Context(), dns)
	base := new(recordingPublicSockets)
	guard := &publicSocketDialer{
		base:         base,
		egressDevice: allowWANDevice("wan0", public.Addr),
		verifySocket: func(any, string) error { return nil },
	}
	resolver := dialer.NewResolveDialer(ctx, guard, false, "", adapter.DNSQueryOptions{}, 0)
	host := M.Socksaddr{Fqdn: "member.example", Port: public.Port}

	_, err := resolver.DialContext(ctx, "tcp", host)
	require.NoError(t, err)
	dns.ips = []netip.Addr{privateIP}
	_, err = resolver.DialContext(ctx, "tcp", host)
	require.ErrorIs(t, err, errSubscriptionDestination, "changed DNS result")
	_, err = resolver.DialContext(ctx, "udp", M.SocksaddrFrom(privateIP, 443))
	require.ErrorIs(t, err, errSubscriptionDestination, "private UDP")
	conn, err := resolver.DialContext(ctx, "udp", public)
	require.NoError(t, err)
	_, ok := conn.(syscall.Conn)
	require.False(t, ok, "connected UDP exposes its raw socket")
	_, ok = conn.(net.PacketConn)
	require.False(t, ok, "connected UDP exposes per-packet destinations")
	_, ok = conn.(interface{ Upstream() any })
	require.False(t, ok, "connected UDP exposes its unguarded upstream")
	require.Equal(t, []M.Socksaddr{public, public}, base.dials, "socket dial destinations")
}

func TestSubscriptionEgressPinsPacketDestinationAndGuardsWrites(t *testing.T) {
	privateIP := netip.MustParseAddr("192.168.1.2")
	public := M.SocksaddrFrom(netip.MustParseAddr("8.8.8.8"), 443)
	dns := &subscriptionDNS{ips: []netip.Addr{privateIP, public.Addr}}
	ctx := service.ContextWith[adapter.DNSRouter](t.Context(), dns)
	base := new(recordingPublicSockets)
	guard := &publicSocketDialer{
		base:         base,
		egressDevice: allowWANDevice("wan0", public.Addr),
		verifySocket: func(any, string) error { return nil },
	}
	resolver := dialer.NewResolveDialer(ctx, guard, false, "", adapter.DNSQueryOptions{}, 0)
	host := M.Socksaddr{Fqdn: "member.example", Port: public.Port}
	conn, err := resolver.ListenPacket(ctx, host)
	require.NoError(t, err)
	require.Equal(t, []M.Socksaddr{public}, base.listens, "socket listen destinations")
	dns.ips = []netip.Addr{privateIP}
	_, err = conn.WriteTo([]byte{1}, host)
	require.NoError(t, err)
	for _, dst := range []net.Addr{
		M.SocksaddrFrom(privateIP, 443),
		M.Socksaddr{Fqdn: "other.example", Port: 443},
		&net.UDPAddr{},
	} {
		_, err := conn.WriteTo([]byte{1}, dst)
		require.ErrorIs(t, err, errSubscriptionDestination, "WriteTo(%v)", dst)
	}
	mappedPrivate := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("::ffff:192.168.1.2"), 443))
	_, err = (&publicPacketConn{PacketConn: &base.packet}).WriteTo([]byte{1}, mappedPrivate)
	require.ErrorIs(t, err, errSubscriptionDestination, "mapped address WriteTo")
	require.Equal(t, []netip.AddrPort{public.AddrPort()}, base.packet.writes, "socket writes")
}

type subscriptionDNS struct {
	adapter.DNSRouter
	ips []netip.Addr
}

func (d *subscriptionDNS) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return d.ips, nil
}

type recordingPublicSockets struct {
	dials   []M.Socksaddr
	listens []M.Socksaddr
	packet  recordingPublicPackets
}

func (s *recordingPublicSockets) DialContext(_ context.Context, _ string, dst M.Socksaddr) (net.Conn, error) {
	s.dials = append(s.dials, dst)
	return &net.UDPConn{}, nil
}

func (s *recordingPublicSockets) ListenPacket(_ context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	s.listens = append(s.listens, dst)
	return &s.packet, nil
}

type recordingPublicPackets struct {
	net.PacketConn
	writes []netip.AddrPort
}

func (c *recordingPublicPackets) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writes = append(c.writes, addr.(*net.UDPAddr).AddrPort())
	return len(p), nil
}

func allowWANDevice(device string, allowed ...netip.Addr) func(context.Context, netip.Addr) (string, error) {
	return func(_ context.Context, ip netip.Addr) (string, error) {
		if slices.Contains(allowed, ip.Unmap()) {
			return device, nil
		}
		return "", publicip.ErrEgressNotAllowed
	}
}

func TestSubscriptionEgressRouteAndSocketGuard(t *testing.T) {
	routerWAN := netip.MustParseAddr("1.1.1.1")
	lanIPv6 := netip.MustParseAddr("2606:4700:1::10")
	otherWAN := netip.MustParseAddr("9.9.9.9")
	legitWAN := netip.MustParseAddr("8.8.8.8")
	for _, ip := range []netip.Addr{routerWAN, lanIPv6, otherWAN, legitWAN} {
		require.True(t, publicip.Allowed(ip), "fixture %s must pass publicip.Allowed", ip)
	}

	var boundDevices []string
	var verifiedDevices []string
	base := new(recordingPublicSockets)
	egress := func(_ context.Context, ip netip.Addr) (string, error) {
		switch ip.Unmap() {
		case legitWAN:
			return "wan0", nil
		case otherWAN:
			return "wan1", nil
		default:
			// Router-owned WAN address and LAN on-link IPv6 global address fail
			// kernel route admission.
			return "", publicip.ErrEgressNotAllowed
		}
	}
	guard := &publicSocketDialer{
		dialerFor: func(device string) (N.Dialer, error) {
			boundDevices = append(boundDevices, device)
			return base, nil
		},
		egressDevice: egress,
		verifySocket: func(_ any, device string) error {
			verifiedDevices = append(verifiedDevices, device)
			return nil
		},
	}

	// Reject router-owned WAN and LAN on-link IPv6 on TCP, UDP, and ListenPacket.
	for _, tc := range []struct {
		name string
		ip   netip.Addr
	}{
		{"router WAN IPv4", routerWAN},
		{"LAN global IPv6", lanIPv6},
	} {
		dst := M.SocksaddrFrom(tc.ip, 443)
		for _, network := range []string{"tcp", "udp"} {
			conn, err := guard.DialContext(t.Context(), network, dst)
			if conn != nil {
				conn.Close()
			}
			require.ErrorIs(t, err, errSubscriptionDestination, "%s %s", network, tc.name)
			require.NotContains(t, err.Error(), tc.ip.String(), "%s %s error leaked IP", network, tc.name)
		}
		pkt, err := guard.ListenPacket(t.Context(), dst)
		if pkt != nil {
			pkt.Close()
		}
		require.ErrorIs(t, err, errSubscriptionDestination, "ListenPacket %s", tc.name)
	}

	// Legitimate WAN destination succeeds on TCP, UDP, and ListenPacket, and
	// binds + verifies the approved device.
	legitDst := M.SocksaddrFrom(legitWAN, 443)
	_, err := guard.DialContext(t.Context(), "tcp", legitDst)
	require.NoError(t, err, "TCP legit WAN")
	_, err = guard.DialContext(t.Context(), "udp", legitDst)
	require.NoError(t, err, "UDP legit WAN")
	pkt, err := guard.ListenPacket(t.Context(), legitDst)
	require.NoError(t, err, "ListenPacket legit WAN")
	require.Equal(t, []string{"wan0", "wan0", "wan0"}, boundDevices, "bound devices")
	require.Equal(t, []string{"wan0", "wan0", "wan0"}, verifiedDevices, "verified devices")

	// Unconnected UDP WriteTo must enforce the same egress policy on every
	// destination, rejecting router-owned WAN, LAN IPv6, and destinations that
	// route out a different interface than the bound socket.
	_, err = pkt.WriteTo([]byte("ok"), M.SocksaddrFrom(legitWAN, 443))
	require.NoError(t, err, "WriteTo legit WAN")
	for _, dst := range []net.Addr{
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(routerWAN, 443)),
		M.SocksaddrFrom(routerWAN, 443),
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(lanIPv6, 443)),
		M.SocksaddrFrom(lanIPv6, 443),
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(otherWAN, 443)),
		M.SocksaddrFrom(otherWAN, 443),
	} {
		_, err := pkt.WriteTo([]byte("nope"), dst)
		require.ErrorIs(t, err, errSubscriptionDestination, "WriteTo(%v)", dst)
	}
	require.Equal(t, []netip.AddrPort{legitDst.AddrPort()}, base.packet.writes, "unexpected socket writes")

	// Socket binding verification failure must close the socket and fail closed.
	t.Run("socket verification failure closes connection", func(t *testing.T) {
		closed := 0
		closingBase := &closingPublicSockets{onClose: func() { closed++ }}
		failVerify := &publicSocketDialer{
			base:         closingBase,
			egressDevice: allowWANDevice("wan0", legitWAN),
			verifySocket: func(any, string) error { return publicip.ErrEgressNotAllowed },
		}
		_, err := failVerify.DialContext(t.Context(), "tcp", legitDst)
		require.ErrorIs(t, err, errSubscriptionDestination, "TCP verify fail")
		_, err = failVerify.ListenPacket(t.Context(), legitDst)
		require.ErrorIs(t, err, errSubscriptionDestination, "ListenPacket verify fail")
		require.Equal(t, 2, closed, "closed")
	})

	// Without test hooks on non-Linux, publicSocketDialer fails closed.
	if runtime.GOOS != "linux" {
		t.Run("non-linux fails closed without hooks", func(t *testing.T) {
			defaultGuard := &publicSocketDialer{base: base}
			_, err := defaultGuard.DialContext(t.Context(), "tcp", legitDst)
			require.ErrorIs(t, err, errSubscriptionDestination, "non-linux default guard")
		})
	}
}

func TestSubscriptionEgressWriteToCachesWithinTTLAndRechecksAfterExpiry(t *testing.T) {
	dstIP := netip.MustParseAddr("8.8.8.8")
	otherIP := netip.MustParseAddr("1.1.1.1")
	dst := M.SocksaddrFrom(dstIP, 443)
	other := M.SocksaddrFrom(otherIP, 443)
	base := new(recordingPublicSockets)
	allowed := true
	checks := 0
	guard := &publicSocketDialer{
		base: base,
		egressDevice: func(_ context.Context, ip netip.Addr) (string, error) {
			checks++
			if allowed && ip.Unmap() == dstIP {
				return "wan0", nil
			}
			return "", publicip.ErrEgressNotAllowed
		},
		verifySocket: func(any, string) error { return nil },
	}

	pkt, err := guard.ListenPacket(t.Context(), dst)
	require.NoError(t, err, "ListenPacket")
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	pkt.(*publicPacketConn).now = func() time.Time { return now }

	// ListenPacket performed 1 lookup; first WriteTo caches dstIP for packetEgressVerifyTTL.
	checks = 0
	_, err = pkt.WriteTo([]byte("first"), dst)
	require.NoError(t, err, "first WriteTo")
	_, err = pkt.WriteTo([]byte("second-cached"), dst)
	require.NoError(t, err, "second WriteTo within TTL")
	require.Equal(t, 1, checks, "egressDevice calls within TTL")

	// A different destination is never served from dstIP's cache.
	_, err = pkt.WriteTo([]byte("other"), other)
	require.ErrorIs(t, err, errSubscriptionDestination, "WriteTo different denied IP")
	require.Equal(t, 2, checks, "egressDevice calls after different IP")

	// Once TTL expires, a route change denying dstIP is caught immediately.
	allowed = false
	now = now.Add(packetEgressVerifyTTL)
	_, err = pkt.WriteTo([]byte("after-ttl"), dst)
	require.ErrorIs(t, err, errSubscriptionDestination, "WriteTo after TTL expiry and route denial")
	require.Equal(t, 3, checks, "egressDevice calls after TTL expiry")
	require.Equal(t, []netip.AddrPort{dst.AddrPort(), dst.AddrPort()}, base.packet.writes, "socket writes: want only the two admitted writes")
}

type closingPublicSockets struct {
	onClose func()
}

func (s *closingPublicSockets) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return &closingPublicConn{onClose: s.onClose}, nil
}

func (s *closingPublicSockets) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return &closingPublicPacketConn{onClose: s.onClose}, nil
}

type closingPublicConn struct {
	net.Conn
	onClose func()
}

func (c *closingPublicConn) Close() error {
	c.onClose()
	return nil
}

type closingPublicPacketConn struct {
	net.PacketConn
	onClose func()
}

func (c *closingPublicPacketConn) Close() error {
	c.onClose()
	return nil
}
