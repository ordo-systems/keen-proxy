package dnsfront

import (
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestListenDNSSkipsOccupiedTCPPort(t *testing.T) {
	const address = "127.0.0.1:0"
	first, err := net.ListenPacket("udp4", address)
	require.NoError(t, err)
	t.Cleanup(func() { first.Close() })
	collision := first.LocalAddr().String()
	chosen := false
	conflict := false
	udp, tcp, err := listenDNS("udp4", "tcp4", address, func(network, address string) (net.PacketConn, error) {
		if !chosen {
			chosen = true
			return first, nil
		}
		require.ErrorIs(t, first.SetDeadline(time.Time{}), net.ErrClosed, "rejected UDP socket still open before retry")
		return net.ListenPacket(network, address)
	}, func(network, address string) (net.Listener, error) {
		if !conflict {
			conflict = true
			require.Equal(t, "tcp4", network, "first TCP bind = %s %s, want tcp4 %s", network, address, collision)
			require.Equal(t, collision, address, "first TCP bind = %s %s, want tcp4 %s", network, address, collision)
			return nil, &net.OpError{Op: "listen", Net: network, Err: syscall.EADDRINUSE}
		}
		return net.Listen(network, address)
	})
	require.NoError(t, err)
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	require.Equal(t, tcp.Addr().String(), udp.LocalAddr().String(), "UDP address does not match TCP address")
}

func TestListenDNSDoesNotRetryOtherBindErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		address string
		failure error
		count   int
	}{
		{"fixed port", "127.0.0.1:5354", syscall.EADDRINUSE, 1},
		{"permission denied", "127.0.0.1:0", syscall.EACCES, 1},
		{"bounded conflicts", "127.0.0.1:0", syscall.EADDRINUSE, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sockets []net.PacketConn
			_, _, err := listenDNS("udp4", "tcp4", tc.address, func(network, _ string) (net.PacketConn, error) {
				pc, err := net.ListenPacket(network, "127.0.0.1:0")
				if err == nil {
					sockets = append(sockets, pc)
					t.Cleanup(func() { pc.Close() })
				}
				return pc, err
			}, func(string, string) (net.Listener, error) { return nil, tc.failure })
			require.ErrorIs(t, err, tc.failure, "bind error after %d attempts", len(sockets))
			require.Len(t, sockets, tc.count)
			for _, pc := range sockets {
				require.ErrorIs(t, pc.SetDeadline(time.Time{}), net.ErrClosed, "failed bind leaked a UDP socket")
			}
		})
	}
}
