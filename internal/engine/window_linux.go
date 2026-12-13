package engine

import (
	"context"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"
	"unsafe"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"golang.org/x/sys/unix"
)

const windowExperiment = "KEENPROXY_DIRECT_TCP_WINDOW"

type clientWindowKey struct{}

// Keep only bounded socket settings in the flow context, never the SYN itself.
type clientWindow struct {
	mss     int
	clamp   int
	initial uint16
}

func enableSavedSYN(listener *net.TCPListener) bool {
	if os.Getenv(windowExperiment) != "1" {
		return false
	}
	err := control.Conn(listener, func(fd uintptr) error {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_SAVE_SYN, 1)
	})
	return err == nil
}

func withClientWindow(ctx context.Context, conn net.Conn) context.Context {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return ctx
	}
	window, ok := parseClientWindow(savedSYN(tcp))
	if !ok {
		return ctx
	}
	return context.WithValue(ctx, clientWindowKey{}, window)
}

// TCP_SAVED_SYN is binary, so GetsockoptString would truncate at the first NUL.
func savedSYN(conn *net.TCPConn) []byte {
	var buf [120]byte // Maximum IPv4 and TCP headers, including options.
	n := uint32(len(buf))
	err := control.Conn(conn, func(fd uintptr) error {
		_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.IPPROTO_TCP, unix.TCP_SAVED_SYN,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0)
		if errno != 0 {
			return errno
		}
		return nil
	})
	if err != nil || n > uint32(len(buf)) {
		return nil
	}
	return buf[:n]
}

// Linux rounds the initial window to whole MSS units. For scaled windows
// cap the maximum representable receive window without locking SO_RCVBUF.
func parseClientWindow(syn []byte) (clientWindow, bool) {
	if len(syn) < header.IPv4MinimumSize || header.IPVersion(syn) != 4 {
		return clientWindow{}, false
	}
	offset := int(header.IPv4(syn).HeaderLength())
	if offset < header.IPv4MinimumSize || len(syn) < offset+header.TCPMinimumSize {
		return clientWindow{}, false
	}
	tcp := header.TCP(syn[offset:])
	if tcp.DataOffset() < header.TCPMinimumSize || int(tcp.DataOffset()) > len(tcp) {
		return clientWindow{}, false
	}
	options := header.ParseSynOptions(tcp.Options(), false)
	// Avoid tiny segments and windows, absent scaling, and jumbo frames.
	if options.MSS < 1200 || options.MSS > 1460 || options.WS < 0 || tcp.WindowSize() < 16384 {
		return clientWindow{}, false
	}
	clamp := 65535 << options.WS
	if options.WS == 0 {
		clamp = int(tcp.WindowSize())
	}
	return clientWindow{mss: int(options.MSS), clamp: clamp, initial: tcp.WindowSize()}, true
}

func registerWindowDirect(registry *outbound.Registry) {
	if os.Getenv(windowExperiment) == "1" {
		outbound.Register(registry, C.TypeDirect, newWindowDirect)
	}
}

// Preserve the native outbound for user-defined profiles and all non-TCP paths.
type windowDirect struct {
	*direct.Outbound
	manager adapter.NetworkManager
	logger  log.ContextLogger
}

func newWindowDirect(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.DirectOutboundOptions) (adapter.Outbound, error) {
	base, err := direct.NewOutbound(ctx, router, logger, tag, options)
	if err != nil || tag != "direct" {
		return base, err
	}
	native := base.(*direct.Outbound)
	manager := service.FromContext[adapter.NetworkManager](ctx)
	if !native.IsEmpty() || manager == nil {
		return base, nil
	}
	return &windowDirect{Outbound: native, manager: manager, logger: logger}, nil
}

// sing-box routes TCP through DialParallelNetwork even for a single IP.
// Leave resolution, alternate destinations and TUN loop checks to native direct.
func (d *windowDirect) DialParallelNetwork(
	ctx context.Context, network string, dst M.Socksaddr, addresses []netip.Addr,
	strategy *C.NetworkStrategy, types, fallback []C.InterfaceType, delay time.Duration,
) (net.Conn, error) {
	if len(addresses) == 0 && strategy == nil && len(types) == 0 && len(fallback) == 0 && delay == 0 {
		if window, ok := d.originalWindow(ctx, network, dst); ok {
			return d.dialWindow(ctx, dst, window)
		}
	}
	return d.Outbound.DialParallelNetwork(ctx, network, dst, addresses, strategy, types, fallback, delay)
}

// Selectors can dispatch directly to DialContext instead of the parallel path.
func (d *windowDirect) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	if window, ok := d.originalWindow(ctx, network, dst); ok {
		return d.dialWindow(ctx, dst, window)
	}
	return d.Outbound.DialContext(ctx, network, dst)
}

func (d *windowDirect) originalWindow(ctx context.Context, network string, dst M.Socksaddr) (clientWindow, bool) {
	window, ok := ctx.Value(clientWindowKey{}).(clientWindow)
	if !ok || network != N.NetworkTCP || !dst.Addr.Is4() {
		return clientWindow{}, false
	}
	meta := adapter.ContextFrom(ctx)
	if meta == nil || meta.InboundType != C.TypeRedirect || meta.OriginDestination != dst {
		return clientWindow{}, false
	}
	if monitor := d.manager.InterfaceMonitor(); monitor != nil && len(monitor.MyInterfaces()) != 0 {
		return clientWindow{}, false
	}
	return window, true
}

func (d *windowDirect) dialWindow(ctx context.Context, dst M.Socksaddr, window clientWindow) (net.Conn, error) {
	// Clone before registering the per-flow control. The engine's registry
	// and direct outbound are shared by concurrent clients and DNS queries.
	local := service.ExtendContext(ctx)
	local = service.ContextWith[adapter.NetworkManager](local, windowNetwork{d.manager, window})
	var options option.DialerOptions
	options.UDPFragmentDefault = true
	socket, err := dialer.NewDefault(local, options)
	if err != nil {
		return nil, err
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = d.Tag()
	metadata.Destination = dst
	d.logger.InfoContext(ctx, "outbound connection to ", dst)
	return socket.DialContext(ctx, N.NetworkTCP, dst)
}

// The pinned dialer appends the manager's mark hook to its pre-connect
// controls. Preserve that hook and its errors before applying optional hints.
type windowNetwork struct {
	adapter.NetworkManager
	window clientWindow
}

func (n windowNetwork) AutoRedirectOutputMarkFunc() control.Func {
	return control.Append(n.NetworkManager.AutoRedirectOutputMarkFunc(), func(_, _ string, raw syscall.RawConn) error {
		_ = control.Raw(raw, n.window.apply)
		return nil
	})
}

// On Linux with a 128 KiB receive buffer the initial space is commonly
// 65536 bytes. Rounding down to 51 segments of 1285 preserves a full
// 16-bit window. Never increase the client's MSS or pin the receive buffer.
func (w clientWindow) apply(fd uintptr) error {
	mss := w.mss
	if w.initial == 65535 && mss > 1285 {
		size, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		if err == nil && size == 128<<10 {
			mss = 1285
		}
	}
	if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, mss); err != nil {
		return err
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, w.clamp)
}
