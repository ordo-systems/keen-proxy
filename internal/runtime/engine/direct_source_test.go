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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
				require.NoError(t, err)
			}
			defer listener.Close()
			receiver, err := net.ListenUDP("udp"+tc.family, &net.UDPAddr{IP: net.ParseIP(tc.host)})
			require.NoError(t, err)
			defer receiver.Close()
			options := map[string]any{"type": "direct"}
			if tc.ipv4 != "" {
				options["inet4_bind_address"] = tc.ipv4
			}
			if tc.ipv6 != "" {
				options["inet6_bind_address"] = tc.ipv6
			}
			e := &Engine{}
			_, err = e.Apply(outboundConfig(t, options))
			require.NoError(t, err)
			defer e.Close()
			o, engCtx, ok := e.Outbound("node")
			require.True(t, ok, "configured Direct outbound did not start")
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
				require.ErrorIs(t, tcpErr, syscall.EADDRNOTAVAIL, "missing source should fail at bind for TCP")
				require.ErrorIs(t, udpErr, syscall.EADDRNOTAVAIL, "missing source should fail at bind for UDP")
				return
			}
			require.NoError(t, tcpErr, "valid source should work for TCP")
			require.NoError(t, udpErr, "valid source should work for UDP")
			deadline, _ := ctx.Deadline()
			_ = listener.SetDeadline(deadline)
			peer, err := listener.AcceptTCP()
			require.NoError(t, err)
			defer peer.Close()
			assert.Equal(t, netip.MustParseAddr(tc.wantSource), peer.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap(), "TCP peer")
			_, err = udp.WriteTo([]byte{1}, udpDst.UDPAddr())
			require.NoError(t, err)
			_ = receiver.SetReadDeadline(deadline)
			_, from, err := receiver.ReadFromUDPAddrPort(make([]byte, 1))
			require.NoError(t, err)
			assert.Equal(t, netip.MustParseAddr(tc.wantSource), from.Addr().Unmap(), "UDP peer")
		})
	}
}
