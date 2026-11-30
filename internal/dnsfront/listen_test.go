package dnsfront

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestListenDNSSkipsOccupiedTCPPort(t *testing.T) {
	const address = "127.0.0.1:0"
	first, err := net.ListenPacket("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { first.Close() })
	collision := first.LocalAddr().String()
	blocker, err := net.Listen("tcp4", collision)
	if err == nil {
		t.Cleanup(func() { blocker.Close() })
	} else if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatal(err)
	}
	chosen := false
	udp, tcp, err := listenDNS("udp4", "tcp4", address, func(network, address string) (net.PacketConn, error) {
		if !chosen {
			chosen = true
			return first, nil
		}
		return net.ListenPacket(network, address)
	}, net.Listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	if got := udp.LocalAddr().String(); got == collision || got != tcp.Addr().String() {
		t.Fatalf("UDP on %s, TCP on %s, occupied TCP port at %s", got, tcp.Addr(), collision)
	}
	if err := first.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("rejected UDP socket is still open: %v", err)
	}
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
			if !errors.Is(err, tc.failure) || len(sockets) != tc.count {
				t.Fatalf("bind error = %v after %d attempts, want %v after %d", err, len(sockets), tc.failure, tc.count)
			}
			for _, pc := range sockets {
				if err := pc.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("failed bind leaked a UDP socket: %v", err)
				}
			}
		})
	}
}
