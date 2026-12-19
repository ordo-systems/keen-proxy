package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/ordo-systems/keen-proxy/internal/platform/publicip"
)

func TestSubscriptionEgressRegistryRejectsLocalDestination(t *testing.T) {
	e := &Engine{}
	t.Cleanup(func() { e.Close() })
	_, err := e.Apply([]byte(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"subscription-egress","tag":"guard"}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	out, ctx, ok := e.Outbound("guard")
	if !ok {
		t.Fatal("missing subscription egress")
	}
	dst := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 443)
	for _, network := range []string{"tcp", "udp"} {
		conn, err := out.DialContext(ctx, network, dst)
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, errSubscriptionDestination) {
			t.Errorf("%s loopback: got %v, want the destination policy error", network, err)
		}
	}
	packets, err := out.ListenPacket(ctx, dst)
	if packets != nil {
		packets.Close()
	}
	if !errors.Is(err, errSubscriptionDestination) {
		t.Errorf("packet listener loopback: got %v, want the destination policy error", err)
	}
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

	if _, err := resolver.DialContext(ctx, "tcp", host); err != nil {
		t.Fatal(err)
	}
	dns.ips = []netip.Addr{privateIP}
	if _, err := resolver.DialContext(ctx, "tcp", host); !errors.Is(err, errSubscriptionDestination) {
		t.Fatalf("changed DNS result: got %v", err)
	}
	if _, err := resolver.DialContext(ctx, "udp", M.SocksaddrFrom(privateIP, 443)); !errors.Is(err, errSubscriptionDestination) {
		t.Fatalf("private UDP: got %v", err)
	}
	conn, err := resolver.DialContext(ctx, "udp", public)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := conn.(syscall.Conn); ok {
		t.Fatal("connected UDP exposes its raw socket")
	}
	if _, ok := conn.(net.PacketConn); ok {
		t.Fatal("connected UDP exposes per-packet destinations")
	}
	if _, ok := conn.(interface{ Upstream() any }); ok {
		t.Fatal("connected UDP exposes its unguarded upstream")
	}
	if !slices.Equal(base.dials, []M.Socksaddr{public, public}) {
		t.Fatalf("socket dial destinations: %v", base.dials)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(base.listens, []M.Socksaddr{public}) {
		t.Fatalf("socket listen destinations: %v", base.listens)
	}
	dns.ips = []netip.Addr{privateIP}
	if _, err := conn.WriteTo([]byte{1}, host); err != nil {
		t.Fatal(err)
	}
	for _, dst := range []net.Addr{
		M.SocksaddrFrom(privateIP, 443),
		M.Socksaddr{Fqdn: "other.example", Port: 443},
		&net.UDPAddr{},
	} {
		if _, err := conn.WriteTo([]byte{1}, dst); !errors.Is(err, errSubscriptionDestination) {
			t.Fatalf("WriteTo(%v): got %v", dst, err)
		}
	}
	mappedPrivate := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("::ffff:192.168.1.2"), 443))
	if _, err := (&publicPacketConn{PacketConn: &base.packet}).WriteTo([]byte{1}, mappedPrivate); !errors.Is(err, errSubscriptionDestination) {
		t.Fatalf("mapped address WriteTo: got %v", err)
	}
	if !slices.Equal(base.packet.writes, []netip.AddrPort{public.AddrPort()}) {
		t.Fatalf("socket writes: %v", base.packet.writes)
	}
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
		if !publicip.Allowed(ip) {
			t.Fatalf("fixture %s must pass publicip.Allowed", ip)
		}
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
			if !errors.Is(err, errSubscriptionDestination) {
				t.Fatalf("%s %s: got %v, want errSubscriptionDestination", network, tc.name, err)
			}
			if strings.Contains(err.Error(), tc.ip.String()) {
				t.Fatalf("%s %s error leaked IP: %v", network, tc.name, err)
			}
		}
		pkt, err := guard.ListenPacket(t.Context(), dst)
		if pkt != nil {
			pkt.Close()
		}
		if !errors.Is(err, errSubscriptionDestination) {
			t.Fatalf("ListenPacket %s: got %v, want errSubscriptionDestination", tc.name, err)
		}
	}

	// Legitimate WAN destination succeeds on TCP, UDP, and ListenPacket, and
	// binds + verifies the approved device.
	legitDst := M.SocksaddrFrom(legitWAN, 443)
	if _, err := guard.DialContext(t.Context(), "tcp", legitDst); err != nil {
		t.Fatalf("TCP legit WAN: %v", err)
	}
	if _, err := guard.DialContext(t.Context(), "udp", legitDst); err != nil {
		t.Fatalf("UDP legit WAN: %v", err)
	}
	pkt, err := guard.ListenPacket(t.Context(), legitDst)
	if err != nil {
		t.Fatalf("ListenPacket legit WAN: %v", err)
	}
	if !slices.Equal(boundDevices, []string{"wan0", "wan0", "wan0"}) {
		t.Fatalf("bound devices = %v, want [wan0 wan0 wan0]", boundDevices)
	}
	if !slices.Equal(verifiedDevices, []string{"wan0", "wan0", "wan0"}) {
		t.Fatalf("verified devices = %v, want [wan0 wan0 wan0]", verifiedDevices)
	}

	// Unconnected UDP WriteTo must enforce the same egress policy on every
	// destination, rejecting router-owned WAN, LAN IPv6, and destinations that
	// route out a different interface than the bound socket.
	if _, err := pkt.WriteTo([]byte("ok"), M.SocksaddrFrom(legitWAN, 443)); err != nil {
		t.Fatalf("WriteTo legit WAN: %v", err)
	}
	for _, dst := range []net.Addr{
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(routerWAN, 443)),
		M.SocksaddrFrom(routerWAN, 443),
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(lanIPv6, 443)),
		M.SocksaddrFrom(lanIPv6, 443),
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(otherWAN, 443)),
		M.SocksaddrFrom(otherWAN, 443),
	} {
		if _, err := pkt.WriteTo([]byte("nope"), dst); !errors.Is(err, errSubscriptionDestination) {
			t.Fatalf("WriteTo(%v): got %v, want errSubscriptionDestination", dst, err)
		}
	}
	if !slices.Equal(base.packet.writes, []netip.AddrPort{legitDst.AddrPort()}) {
		t.Fatalf("unexpected socket writes: %v", base.packet.writes)
	}

	// Socket binding verification failure must close the socket and fail closed.
	t.Run("socket verification failure closes connection", func(t *testing.T) {
		closed := 0
		closingBase := &closingPublicSockets{onClose: func() { closed++ }}
		failVerify := &publicSocketDialer{
			base:         closingBase,
			egressDevice: allowWANDevice("wan0", legitWAN),
			verifySocket: func(any, string) error { return publicip.ErrEgressNotAllowed },
		}
		if _, err := failVerify.DialContext(t.Context(), "tcp", legitDst); !errors.Is(err, errSubscriptionDestination) {
			t.Fatalf("TCP verify fail: got %v", err)
		}
		if _, err := failVerify.ListenPacket(t.Context(), legitDst); !errors.Is(err, errSubscriptionDestination) {
			t.Fatalf("ListenPacket verify fail: got %v", err)
		}
		if closed != 2 {
			t.Fatalf("closed = %d, want 2", closed)
		}
	})

	// Without test hooks on non-Linux, publicSocketDialer fails closed.
	if runtime.GOOS != "linux" {
		t.Run("non-linux fails closed without hooks", func(t *testing.T) {
			defaultGuard := &publicSocketDialer{base: base}
			if _, err := defaultGuard.DialContext(t.Context(), "tcp", legitDst); !errors.Is(err, errSubscriptionDestination) {
				t.Fatalf("non-linux default guard: got %v, want errSubscriptionDestination", err)
			}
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
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	pkt.(*publicPacketConn).now = func() time.Time { return now }

	// ListenPacket performed 1 lookup; first WriteTo caches dstIP for packetEgressVerifyTTL.
	checks = 0
	if _, err := pkt.WriteTo([]byte("first"), dst); err != nil {
		t.Fatalf("first WriteTo: %v", err)
	}
	if _, err := pkt.WriteTo([]byte("second-cached"), dst); err != nil {
		t.Fatalf("second WriteTo within TTL: %v", err)
	}
	if checks != 1 {
		t.Fatalf("egressDevice calls within TTL = %d, want 1", checks)
	}

	// A different destination is never served from dstIP's cache.
	if _, err := pkt.WriteTo([]byte("other"), other); !errors.Is(err, errSubscriptionDestination) {
		t.Fatalf("WriteTo different denied IP: got %v, want errSubscriptionDestination", err)
	}
	if checks != 2 {
		t.Fatalf("egressDevice calls after different IP = %d, want 2", checks)
	}

	// Once TTL expires, a route change denying dstIP is caught immediately.
	allowed = false
	now = now.Add(packetEgressVerifyTTL)
	if _, err := pkt.WriteTo([]byte("after-ttl"), dst); !errors.Is(err, errSubscriptionDestination) {
		t.Fatalf("WriteTo after TTL expiry and route denial: got %v, want errSubscriptionDestination", err)
	}
	if checks != 3 {
		t.Fatalf("egressDevice calls after TTL expiry = %d, want 3", checks)
	}
	if !slices.Equal(base.packet.writes, []netip.AddrPort{dst.AddrPort(), dst.AddrPort()}) {
		t.Fatalf("socket writes = %v, want only the two admitted writes", base.packet.writes)
	}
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
