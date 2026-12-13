package engine

import (
	"context"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

// Exercise the engine's TCP admission, route and outbound. Only the original
// destination normally supplied by netfilter is synthetic.
func TestDirectTCPWindow(t *testing.T) {
	server, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	err = control.Conn(server, func(fd uintptr) error {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_SAVE_SYN, 1)
	})
	if err == unix.ENOPROTOOPT {
		t.Skip("kernel lacks TCP_SAVE_SYN")
	}
	if err != nil {
		t.Fatal(err)
	}
	// Measure this kernel's loopback defaults instead of assuming a fixed MTU,
	// receive memory limit or initial window rounding policy.
	local := server.Addr().String()
	plain := observeSYN(t, local, server, nil)
	defaultBuffer, err := control.Conn0(server, func(fd uintptr) (int, error) {
		return unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, enabled, tag string
		original           bool
	}{
		{"disabled", "0", "direct", true},
		{"custom", "1", "other", true},
		{"changed-destination", "1", "direct", false},
		{"direct", "1", "direct", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KEENPROXY_DIRECT_TCP_WINDOW", tc.enabled)
			var engine Engine
			config := `{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"` + tc.tag + `"}]}`
			if _, err := engine.Apply([]byte(config)); err != nil {
				t.Fatal(err)
			}
			defer engine.Close()
			state := engine.inbound
			in := gatedListener{barrier: state.barrier, options: listener.Options{
				Context: state.ctx, Logger: log.NewNOPFactory().Logger(), Network: []string{"tcp"},
				ConnectionHandler: tcpHandlerFunc(func(ctx context.Context, conn net.Conn, m adapter.InboundContext, close N.CloseHandlerFunc) {
					m.Inbound, m.InboundType = "tcp-in", "redirect"
					m.Destination = M.SocksaddrFromNet(server.Addr()).Unwrap()
					if tc.original {
						m.OriginDestination = m.Destination
					}
					state.router.RouteConnectionEx(ctx, conn, m, close)
				}),
			}}
			if err := in.start(); err != nil {
				t.Fatal(err)
			}
			defer in.close()
			for _, profile := range []synProfile{
				{mss: 1460, clamp: 29200}, {mss: 1460, clamp: 262144}, {mss: 1380, clamp: 4194304},
				{mss: 1460, receiveBuffer: 8388608}, {mss: 1460, clamp: 8192},
			} {
				want := plain
				if tc.name == "direct" && profile.clamp != 8192 {
					want = observeSYN(t, local, server, &profile)
					if profile.receiveBuffer != 0 {
						if want.window != 65535 || defaultBuffer != 128<<10 || plain.window != 65495 {
							continue // This kernel cannot reproduce the large-window fixture.
						}
						want.mss = 1285
					}
					if want.scale < 0 {
						t.Skip("window scaling disabled by kernel")
					}
				}
				got := observeSYN(t, in.tcp.TCPListener().Addr().String(), server, &profile)
				t.Logf("profile %+v: server %+v", profile, got)
				if got != want {
					t.Errorf("profile %+v: got %+v, want %+v", profile, got, want)
				}
			}
		})
	}
}

type synProfile struct {
	mss, clamp, receiveBuffer int
}

type observedSYN struct {
	window uint16
	scale  int
	mss    uint16
}

func observeSYN(t *testing.T, address string, server *net.TCPListener, profile *synProfile) observedSYN {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	dialer := net.Dialer{Deadline: deadline}
	if profile != nil {
		dialer.Control = func(_, _ string, raw syscall.RawConn) error {
			return control.Raw(raw, func(fd uintptr) error {
				if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, profile.mss); err != nil {
					return err
				}
				if profile.receiveBuffer != 0 {
					return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, profile.receiveBuffer)
				}
				return unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, profile.clamp)
			})
		}
	}
	client, err := dialer.Dial("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if err := server.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	peer, err := server.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var data [2]byte
	if _, err := io.ReadFull(peer, data[:]); err != nil || string(data[:]) != "ok" {
		t.Fatalf("forwarded %q: %v", data, err)
	}
	syn := savedSYN(peer)
	if len(syn) < 40 {
		t.Fatal("no server SYN")
	}
	tcp := header.TCP(syn[header.IPv4(syn).HeaderLength():])
	options := header.ParseSynOptions(tcp.Options(), false)
	return observedSYN{window: tcp.WindowSize(), scale: options.WS, mss: options.MSS}
}
