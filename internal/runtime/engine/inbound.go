package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/redir"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/ordo-systems/keen-proxy/internal/domain/fakeip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// The interception inbounds below adapt sing-box's GPLv3 redirect and tproxy
// protocols. Their listeners can pause new admissions without tearing down
// established flows or UDP NAT state.
type inboundStateKey struct{}

// The engine serializes the listener lifecycle, including scope cleanup.
type inboundState struct {
	ctx         context.Context
	outbounds   adapter.OutboundManager
	fakeIP      *fakeip.Store         // durable reverse lookups; owned by the mapping transport
	fakeIPNames []string              // candidate names, checked before core start
	fakeNames   map[string]netip.Addr // committed once under Engine.mu, then immutable
	held        bool
	barrier     *admissionBarrier
	listeners   []*gatedListener
	local       *localDeliveryTracker
	router      adapter.Router // immutable once published as an active generation
	sourceFence *sourceFence

	onConnectionError  func(netip.Addr, string)
	connectionLogLevel log.Level
}

func newInboundState(held bool) *inboundState {
	return &inboundState{held: held, barrier: &admissionBarrier{udpHeld: held}}
}

func (s *inboundState) ensureLocal(logger log.ContextLogger, scope *adapter.Scope) *localDeliveryTracker {
	if s.local == nil {
		s.local = newPlatformLocalDelivery(logger)
		s.local.Start()
		scope.Add(s.local.Close)
	}
	return s.local
}

func (s *inboundState) start(scope *adapter.Scope, listeners ...*gatedListener) error {
	for _, l := range listeners {
		scope.Add(l.close)
	}
	s.listeners = append(s.listeners, listeners...)
	if s.held {
		return nil
	}
	return startListeners(listeners)
}

// Bind every TCP socket in the batch before starting any accept loop. Roll
// back staged sockets here so the caller sees close errors as well as bind errors.
func startListeners(listeners []*gatedListener) error {
	for i, l := range listeners {
		if err := l.bindTCP(); err != nil {
			for _, prior := range listeners[:i] {
				// A nonnil done channel means this accept loop was already
				// started, even if it is parked or has since exited.
				if prior.accept.done != nil {
					continue
				}
				if closeErr := prior.stopTCP(); closeErr != nil {
					err = errors.Join(err, fmt.Errorf("close TCP interception listener on port %d after failed bind: %w",
						prior.options.Listen.ListenPort, closeErr))
				}
			}
			return err
		}
	}
	for _, l := range listeners {
		if err := l.start(); err != nil {
			return err
		}
	}
	return nil
}

func (s *inboundState) pause() error {
	s.held = true
	// Existing NAT mappings keep receiving UDP; only Prepare for a new
	// mapping is held. Park TCP accept loops before inspecting pending flows.
	s.barrier.holdUDP(true)
	for _, l := range s.listeners {
		if err := l.accept.pause(); err != nil {
			return err
		}
	}
	return nil
}

// activate starts a replacement's listeners. Resuming the old instance
// instead unparks its accept loops, with no new bind.
func (s *inboundState) activate() error {
	if err := startListeners(s.listeners); err != nil {
		return err
	}
	return s.resume()
}

func (s *inboundState) resume() error {
	var err error
	for _, l := range s.listeners {
		if resumeErr := l.accept.unpause(); resumeErr != nil {
			err = errors.Join(err, resumeErr)
		}
	}
	s.held = false
	s.barrier.holdUDP(false)
	return err
}

func registerGatedInbounds(registry *inbound.Registry) {
	inbound.Register[option.RedirectInboundOptions](registry, C.TypeRedirect, newGatedRedirect)
	inbound.Register[option.TProxyInboundOptions](registry, C.TypeTProxy, newGatedTProxy)
}

func gatedState(ctx context.Context) *inboundState {
	state, _ := ctx.Value(inboundStateKey{}).(*inboundState)
	if state == nil {
		return newInboundState(false)
	}
	return state
}

// gatedRedirect shares one redirect handler and route tag across the TCP port range.
type gatedRedirect struct {
	inbound.Adapter
	router    adapter.Router
	logger    log.ContextLogger
	listeners []*gatedListener
	firstPort uint16
	lastPort  uint16
	local     *localDeliveryTracker
	state     *inboundState
}

func newGatedRedirect(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.RedirectInboundOptions) (adapter.Inbound, error) {
	if options.ListenPort == 0 {
		return nil, errors.New("TCP redirect requires a nonzero listen port")
	}
	state := gatedState(ctx)
	g := &gatedRedirect{
		Adapter:   inbound.NewAdapter(C.TypeRedirect, tag),
		router:    router,
		logger:    logger,
		firstPort: options.ListenPort,
		lastPort:  model.TCPRedirectLastPort(options.ListenPort),
		state:     state,
	}
	for port := int(g.firstPort); port <= int(g.lastPort); port++ {
		options.ListenPort = uint16(port)
		g.listeners = append(g.listeners, &gatedListener{
			options: listener.Options{
				Context:           ctx,
				Logger:            logger,
				Network:           []string{N.NetworkTCP},
				Listen:            options.ListenOptions,
				ConnectionHandler: g,
			},
			barrier: state.barrier,
			fence:   state.sourceFence,
		})
	}
	return g, nil
}

func (g *gatedRedirect) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if g.local == nil {
		g.local = g.state.ensureLocal(g.logger, scope)
	}
	return g.state.start(scope, g.listeners...)
}

func (g *gatedRedirect) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	destination, err := control.GetOriginalDestination(conn)
	if err != nil {
		conn.Close()
		if onClose != nil {
			onClose(err)
		}
		g.logger.ErrorContext(ctx, "process connection from ", conn.RemoteAddr(), ": get redirect destination: ", err)
		return
	}
	if g.targetsListener(destination, conn.LocalAddr()) {
		rejectSelfLoop(ctx, g.logger, conn, onClose)
		return
	}
	metadata.Inbound = g.Tag()
	metadata.InboundType = g.Type()
	metadata.Destination = M.SocksaddrFromNetIP(destination)
	metadata.OriginDestination = metadata.Destination
	g.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	g.router.RouteConnectionEx(ctx, conn, metadata, g.state.connectionClose(ctx, metadata.Source.Addr, onClose))
}

// REDIRECT can send a flow destined for any local range port to a different
// socket in the range. Transit destinations on those ports must still route.
func (g *gatedRedirect) targetsListener(destination netip.AddrPort, local net.Addr) bool {
	return redirectSelfLoop(destination, local) ||
		(destination.Port() >= g.firstPort && destination.Port() <= g.lastPort && g.local.receives(destination.Addr().Unmap()))
}

// errListenerSelfLoop marks a flow addressed to an interception listener
// itself. Routing it would reach private-address Direct, which dials the same
// listener again and repeats until descriptors run out.
var errListenerSelfLoop = errors.New("direct connection to the interception listener")

// redirectSelfLoop reports whether a REDIRECT connection reached the listener
// without NAT. Conntrack then reports the accepting socket's own address as
// the original destination; a redirected connection keeps its remote one.
func redirectSelfLoop(original netip.AddrPort, local net.Addr) bool {
	listener := M.AddrPortFromNet(local)
	return original.Port() == listener.Port() && original.Addr().Unmap() == listener.Addr().Unmap()
}

// localListenerTarget reports whether a flow on the listener port targets a
// host local-delivery address. Diverted transit traffic keeps its remote
// destination, so only this rare port match checks the cached local-delivery
// snapshot.
func localListenerTarget(destination netip.AddrPort, port uint16, local func(netip.Addr) bool) bool {
	return destination.Port() == port && local(destination.Addr().Unmap())
}

// rejectSelfLoop closes a self-addressed connection quietly. Anyone who can
// reach the router can trigger it, so it logs at debug level only.
func rejectSelfLoop(ctx context.Context, logger log.ContextLogger, conn net.Conn, onClose N.CloseHandlerFunc) {
	logger.DebugContext(ctx, "reject connection from ", conn.RemoteAddr(), ": ", errListenerSelfLoop)
	conn.Close()
	if onClose != nil {
		onClose(errListenerSelfLoop)
	}
}

// gatedTProxy intercepts UDP (and optionally TCP) like sing-box's tproxy
// inbound. UDP's native NAT mapping and write-back sockets survive a pause.
type gatedTProxy struct {
	inbound.Adapter
	ctx        context.Context
	router     adapter.Router
	logger     log.ContextLogger
	listener   gatedListener
	udpNat     *tun.UDPNat
	udpTimeout time.Duration
	port       uint16 // listen port; a local destination on it is a self-loop
	local      *localDeliveryTracker
	state      *inboundState
}

func newGatedTProxy(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TProxyInboundOptions) (adapter.Inbound, error) {
	state := gatedState(ctx)
	t := &gatedTProxy{
		Adapter: inbound.NewAdapter(C.TypeTProxy, tag),
		ctx:     ctx,
		router:  router,
		logger:  logger,
		port:    options.ListenPort,
		state:   state,
	}
	t.udpTimeout = time.Duration(options.UDPTimeout)
	if t.udpTimeout == 0 {
		t.udpTimeout = C.UDPTimeout
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	t.udpNat = tun.NewUDPNat(tun.UDPNatOptions{
		Handler:         t,
		Prepare:         t.preparePacketConnection,
		Timeout:         t.udpTimeout,
		Mapping:         tun.NATMapping(options.UDPMapping),
		Filtering:       tun.NATFiltering(options.UDPFiltering),
		MaxSize:         options.UDPNATMax,
		InterfaceFinder: networkManager.InterfaceFinder(),
	})
	t.listener = gatedListener{
		options: listener.Options{
			Context:           ctx,
			Logger:            logger,
			Network:           options.Network.Build(),
			Listen:            options.ListenOptions,
			ConnectionHandler: t,
			TProxy:            true,
		},
		barrier: state.barrier,
		packet:  t.newPacket,
		fence:   state.sourceFence,
	}
	return t, nil
}

func (t *gatedTProxy) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if t.local == nil {
		t.local = t.state.ensureLocal(t.logger, scope)
	}
	if err := t.udpNat.Start(); err != nil {
		return err
	}
	scope.Add(t.udpNat.Close)
	return t.state.start(scope, &t.listener)
}

func (t *gatedTProxy) InterfaceUpdated(ctx context.Context) {
	if t.local != nil {
		t.local.Refresh()
	}
	t.udpNat.Purge()
}

func (t *gatedTProxy) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.Inbound = t.Tag()
	metadata.InboundType = t.Type()
	metadata.Destination = M.SocksaddrFromNet(conn.LocalAddr()).Unwrap()
	if localListenerTarget(metadata.Destination.AddrPort(), t.port, t.local.receives) {
		rejectSelfLoop(ctx, t.logger, conn, onClose)
		return
	}
	t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	t.router.RouteConnectionEx(ctx, conn, metadata, t.state.connectionClose(ctx, metadata.Source.Addr, onClose))
}

func (t *gatedTProxy) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	a := admissionFrom(ctx)
	if err := ctx.Err(); err != nil {
		_ = N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	if !a.claimUDP() {
		_ = N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	if t.state.sourceFence.quarantined(source.Addr.Unmap()) {
		_ = N.CloseOnHandshakeFailure(conn, onClose, errQuarantinedSource)
		return
	}
	t.logger.InfoContext(ctx, "inbound packet connection from ", source)
	t.logger.InfoContext(ctx, "inbound packet connection to ", destination)
	var metadata adapter.InboundContext
	metadata.Inbound = t.Tag()
	metadata.InboundType = t.Type()
	metadata.Source = source
	metadata.Destination = destination
	metadata.OriginDestination = t.listener.udpAddr
	t.router.RoutePacketConnectionEx(ctx, conn, metadata, t.state.connectionClose(ctx, source.Addr, onClose))
}

func (t *gatedTProxy) newPacket(socket *listener.Listener, packet, oob []byte, source M.Socksaddr) {
	destination, err := redir.GetOriginalDestinationFromOOB(oob)
	if err != nil {
		t.logger.Warn("process packet from ", source, ": get tproxy destination: ", err)
		return
	}
	if localListenerTarget(destination, t.port, t.local.receives) {
		t.logger.Debug("drop packet from ", source, ": ", errListenerSelfLoop)
		return
	}
	t.deliverPacket(socket, packet, source, M.SocksaddrFromNetIP(destination))
}

// deliverPacket fences the datagram before looking up even an existing NAT mapping.
func (t *gatedTProxy) deliverPacket(socket *listener.Listener, packet []byte, source, destination M.Socksaddr) {
	if t.state.sourceFence.quarantined(source.Addr.Unmap()) {
		return
	}
	t.udpNat.NewPacket([][]byte{packet}, source, destination, socket)
}

func (t *gatedTProxy) preparePacketConnection(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
	socket := userData.(*listener.Listener)
	a := t.state.barrier.admitUDP(t.udpTimeout)
	if a == nil {
		return false, nil, nil, nil
	}
	ctx := log.ContextWithNewID(t.ctx)
	writer := &tproxyPacketWriter{
		ctx:         ctx,
		listener:    socket,
		source:      source.AddrPort(),
		destination: destination,
		admission:   a,
		fence:       t.state.sourceFence,
	}
	return true, context.WithValue(ctx, admissionKey{}, a), writer, writer.close
}

// tproxyPacketWriter writes replies back through a tproxy-marked socket,
// adapted from sing-box's tproxy inbound.
type tproxyPacketWriter struct {
	ctx         context.Context
	listener    *listener.Listener
	source      netip.AddrPort
	destination M.Socksaddr
	admission   *admission
	fence       *sourceFence
	access      sync.Mutex
	conn        *net.UDPConn
	closed      bool
}

func (w *tproxyPacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	source := w.source.Addr().Unmap()
	if w.fence.quarantined(source) {
		return errQuarantinedSource
	}
	var conn *net.UDPConn
	var err error
	if destination != w.destination {
		conn, err = w.listenPacket(destination)
		if err != nil {
			return err
		}
		defer conn.Close()
	} else {
		conn, err = w.cachedConn()
		if err != nil {
			return err
		}
	}
	// Socket acquisition may have blocked since the first policy check.
	if w.fence.quarantined(source) {
		return errQuarantinedSource
	}
	_, err = conn.WriteToUDPAddrPort(buffer.Bytes(), w.source)
	return err
}

func (w *tproxyPacketWriter) cachedConn() (*net.UDPConn, error) {
	w.access.Lock()
	defer w.access.Unlock()
	if w.closed {
		return nil, net.ErrClosed
	}
	if w.conn == nil {
		conn, err := w.listenPacket(w.destination)
		if err != nil {
			return nil, err
		}
		w.conn = conn
	}
	return w.conn, nil
}

func (w *tproxyPacketWriter) listenPacket(destination M.Socksaddr) (*net.UDPConn, error) {
	var listenConfig net.ListenConfig
	listenConfig.Control = control.Append(listenConfig.Control, control.ReuseAddr())
	listenConfig.Control = control.Append(listenConfig.Control, redir.TProxyWriteBack())
	packetConn, err := w.listener.ListenPacket(listenConfig, w.ctx, "udp", destination.String())
	if err != nil {
		return nil, err
	}
	return packetConn.(*net.UDPConn), nil
}

func (w *tproxyPacketWriter) close(error) {
	w.access.Lock()
	if w.closed {
		w.access.Unlock()
		return
	}
	w.closed = true
	if w.conn != nil {
		w.conn.Close()
	}
	w.access.Unlock()
	w.admission.release()
}
