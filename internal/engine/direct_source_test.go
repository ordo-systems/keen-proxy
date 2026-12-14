package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// Verify the pinned lx core's real sockets. An unavailable source must fail
// for TCP and UDP without affecting the other address family.
func TestLXDirectSourceSockets(t *testing.T) {
	const missingIPv4 = "192.0.2.78"
	const missingIPv6 = "2001:db8::78"
	sourceIPv4 := "127.0.0.1"
	if probe, err := net.Listen("tcp4", "127.0.0.2:0"); err == nil {
		probe.Close()
		sourceIPv4 = "127.0.0.2"
	}
	for _, tc := range []struct {
		name, family, host, ipv4, ipv6, wantSource string
	}{
		{"explicit IPv4", "4", "127.0.0.1", sourceIPv4, missingIPv6, sourceIPv4},
		{"missing IPv4", "4", "127.0.0.1", missingIPv4, "", ""},
		{"explicit IPv6", "6", "::1", missingIPv4, "::1", "::1"},
		{"system IPv6", "6", "::1", missingIPv4, "", "::1"},
		{"missing IPv6", "6", "::1", "", missingIPv6, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp"+tc.family, &net.TCPAddr{IP: net.ParseIP(tc.host)})
			if err != nil {
				if tc.family == "6" && (errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL)) {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer listener.Close()
			receiver, err := net.ListenUDP("udp"+tc.family, &net.UDPAddr{IP: net.ParseIP(tc.host)})
			if err != nil {
				t.Fatal(err)
			}
			defer receiver.Close()
			options := map[string]any{"type": "direct"}
			if tc.ipv4 != "" {
				options["inet4_bind_address"] = tc.ipv4
			}
			if tc.ipv6 != "" {
				options["inet6_bind_address"] = tc.ipv6
			}
			e := &Engine{}
			if _, err := e.Apply(outboundConfig(t, options)); err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			o, engCtx, ok := e.Outbound("node")
			if !ok {
				t.Fatal("configured Direct outbound did not start")
			}
			ctx, cancel := context.WithTimeout(engCtx, 3*time.Second)
			defer cancel()
			tcpDst := M.ParseSocksaddr(listener.Addr().String())
			udpDst := M.ParseSocksaddr(receiver.LocalAddr().String())
			tcp, tcpErr := o.DialContext(ctx, "tcp", tcpDst)
			udp, udpErr := o.ListenPacket(ctx, udpDst)
			if tcp != nil {
				defer tcp.Close()
			}
			if udp != nil {
				defer udp.Close()
			}
			if tc.wantSource == "" {
				if !errors.Is(tcpErr, syscall.EADDRNOTAVAIL) || !errors.Is(udpErr, syscall.EADDRNOTAVAIL) {
					t.Fatalf("missing source should fail at bind for both protocols: TCP %v, UDP %v", tcpErr, udpErr)
				}
				return
			}
			if tcpErr != nil || udpErr != nil {
				t.Fatalf("valid source should work for both protocols: TCP %v, UDP %v", tcpErr, udpErr)
			}
			deadline, _ := ctx.Deadline()
			_ = listener.SetDeadline(deadline)
			peer, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if got := peer.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap(); got != netip.MustParseAddr(tc.wantSource) {
				t.Errorf("TCP peer = %s, want %s", got, tc.wantSource)
			}
			if _, err := udp.WriteTo([]byte{1}, udpDst.UDPAddr()); err != nil {
				t.Fatal(err)
			}
			_ = receiver.SetReadDeadline(deadline)
			if _, from, err := receiver.ReadFromUDPAddrPort(make([]byte, 1)); err != nil {
				t.Fatal(err)
			} else if got := from.Addr().Unmap(); got != netip.MustParseAddr(tc.wantSource) {
				t.Errorf("UDP peer = %s, want %s", got, tc.wantSource)
			}
		})
	}
}
