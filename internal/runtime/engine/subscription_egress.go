package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	soption "github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/ordo-systems/keen-proxy/internal/platform/publicip"
)

const (
	subscriptionEgressType = "subscription-egress"
	packetEgressVerifyTTL  = 2 * time.Second
)

var errSubscriptionDestination = errors.New("subscription proxy destination is not public")

type subscriptionEgressOptions struct {
	ConnectTimeout soption.Duration      `json:"connect_timeout,omitempty"`
	TCPFastOpen    bool                  `json:"tcp_fast_open,omitempty"`
	TCPMultiPath   bool                  `json:"tcp_multi_path,omitempty"`
	UDPFragment    *bool                 `json:"udp_fragment,omitempty"`
	DomainStrategy option.DomainStrategy `json:"domain_strategy,omitempty"`
	LANInterfaces  []string              `json:"lan_interfaces,omitempty"`
}

type subscriptionEgress struct {
	outbound.Adapter
	N.Dialer
}

func registerSubscriptionEgress(registry *outbound.Registry) {
	outbound.Register(registry, subscriptionEgressType, newSubscriptionEgress)
}

func newSubscriptionEgress(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts subscriptionEgressOptions) (adapter.Outbound, error) {
	baseOpts := option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{
		ConnectTimeout: opts.ConnectTimeout,
		TCPFastOpen:    opts.TCPFastOpen,
		TCPMultiPath:   opts.TCPMultiPath,
		UDPFragment:    opts.UDPFragment,
	}}
	// Validate base dialer options eagerly at Apply time.
	if _, err := dialer.NewDefault(ctx, baseOpts); err != nil {
		return nil, err
	}
	query, err := dialer.NewDNSQueryOptions(ctx, nil, false)
	if err != nil {
		return nil, err
	}
	if strategy := C.DomainStrategy(opts.DomainStrategy); strategy != C.DomainStrategyAsIS {
		query.Strategy = strategy
	}
	lan := append([]string(nil), opts.LANInterfaces...)
	guard := &publicSocketDialer{
		tcpFastOpen: opts.TCPFastOpen,
		egressDevice: func(ctx context.Context, ip netip.Addr) (string, error) {
			return publicip.EgressDevice(ctx, ip, lan)
		},
		dialerFor: func(device string) (N.Dialer, error) {
			boundOpts := baseOpts
			boundOpts.BindInterface = device
			return dialer.NewDefault(ctx, boundOpts)
		},
	}
	// Resolve inside the detour, leaving the original hostname in the proxy's
	// TLS and transport settings. Only the numeric socket dial sees this guard.
	return &subscriptionEgress{
		Adapter: outbound.NewAdapter(subscriptionEgressType, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		Dialer:  dialer.NewResolveDialer(ctx, guard, !opts.TCPFastOpen, "", query, 0),
	}, nil
}

// publicSocketDialer is deliberately not a ParallelNetworkDialer. The sing-box
// resolver must submit each resolved address to the guard before trying it.
type publicSocketDialer struct {
	base         N.Dialer
	tcpFastOpen  bool
	dialerFor    func(device string) (N.Dialer, error)
	egressDevice func(ctx context.Context, ip netip.Addr) (string, error)
	verifySocket func(conn any, device string) error
}

func (d *publicSocketDialer) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	kind := N.NetworkName(network)
	if kind != N.NetworkTCP && kind != N.NetworkUDP {
		return nil, N.ErrUnknownNetwork
	}
	if dst.IsDomain() || dst.Port == 0 || !publicip.Allowed(dst.Addr) {
		return nil, errSubscriptionDestination
	}
	dst.Addr = dst.Addr.Unmap()
	device, err := d.lookupEgressDevice(ctx, dst.Addr)
	if err != nil {
		return nil, err
	}
	base, err := d.dialerForDevice(device)
	if err != nil {
		return nil, errSubscriptionDestination
	}
	conn, err := base.DialContext(ctx, network, dst)
	if err != nil {
		if errors.Is(err, publicip.ErrEgressNotAllowed) {
			return nil, errSubscriptionDestination
		}
		return nil, err
	}
	if !(d.tcpFastOpen && kind == N.NetworkTCP) {
		if err := d.checkSocketDevice(conn, device); err != nil {
			conn.Close()
			return nil, errSubscriptionDestination
		}
	}
	if kind == N.NetworkUDP {
		// Keep connected UDP usable for QUIC, but hide raw socket access and
		// destination-changing APIs. Native consumers such as Cronet can relay
		// through this net.Conn instead of taking over the socket descriptor.
		return &connectedPublicUDP{Conn: conn}, nil
	}
	return conn, nil
}

type connectedPublicUDP struct{ net.Conn }

func (d *publicSocketDialer) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	if dst.IsDomain() || !publicip.Allowed(dst.Addr) {
		return nil, errSubscriptionDestination
	}
	dst.Addr = dst.Addr.Unmap()
	device, err := d.lookupEgressDevice(ctx, dst.Addr)
	if err != nil {
		return nil, err
	}
	base, err := d.dialerForDevice(device)
	if err != nil {
		return nil, errSubscriptionDestination
	}
	conn, err := base.ListenPacket(ctx, dst)
	if err != nil {
		if errors.Is(err, publicip.ErrEgressNotAllowed) {
			return nil, errSubscriptionDestination
		}
		return nil, err
	}
	if err := d.checkSocketDevice(conn, device); err != nil {
		conn.Close()
		return nil, errSubscriptionDestination
	}
	return &publicPacketConn{
		PacketConn:   conn,
		device:       device,
		egressDevice: d.egressDevice,
	}, nil
}

func (d *publicSocketDialer) lookupEgressDevice(ctx context.Context, ip netip.Addr) (string, error) {
	check := d.egressDevice
	if check == nil {
		check = defaultSubscriptionEgressDevice
	}
	device, err := check(ctx, ip)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		return "", errSubscriptionDestination
	}
	if device == "" {
		return "", errSubscriptionDestination
	}
	return device, nil
}

func (d *publicSocketDialer) dialerForDevice(device string) (N.Dialer, error) {
	if d.dialerFor != nil {
		return d.dialerFor(device)
	}
	if d.base != nil {
		return d.base, nil
	}
	return nil, errSubscriptionDestination
}

func (d *publicSocketDialer) checkSocketDevice(conn any, device string) error {
	verify := d.verifySocket
	if verify == nil {
		verify = defaultVerifySocketDevice
	}
	return verify(conn, device)
}

func defaultSubscriptionEgressDevice(ctx context.Context, ip netip.Addr) (string, error) {
	return publicip.EgressDevice(ctx, ip, nil)
}

func defaultVerifySocketDevice(conn any, device string) error {
	sc, ok := common.Cast[syscall.Conn](conn)
	if !ok {
		return publicip.ErrEgressNotAllowed
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return publicip.ErrEgressNotAllowed
	}
	return publicip.VerifySocketDevice(raw, device)
}

// Expose no raw connection or batch-write interface that can skip WriteTo.
type publicPacketConn struct {
	net.PacketConn
	device       string
	egressDevice func(context.Context, netip.Addr) (string, error)
	now          func() time.Time

	mu        sync.Mutex
	cachedIP  netip.Addr
	expiresAt time.Time
}

func (c *publicPacketConn) currentTime() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *publicPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	var ip netip.Addr
	switch dst := addr.(type) {
	case *net.UDPAddr:
		if dst == nil || dst.Zone != "" || dst.Port <= 0 || dst.Port > 65535 {
			return 0, errSubscriptionDestination
		}
		ip = dst.AddrPort().Addr()
		if !publicip.Allowed(ip) {
			return 0, errSubscriptionDestination
		}
		ip = ip.Unmap()
		addr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(dst.Port)))
	case M.Socksaddr:
		if dst.IsDomain() || dst.Port == 0 || !publicip.Allowed(dst.Addr) {
			return 0, errSubscriptionDestination
		}
		ip = dst.Addr.Unmap()
		dst.Addr = ip
		addr = dst.UDPAddr()
	default:
		return 0, errSubscriptionDestination
	}
	if err := c.checkDestinationEgress(ip); err != nil {
		return 0, err
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *publicPacketConn) checkDestinationEgress(ip netip.Addr) error {
	now := c.currentTime()
	c.mu.Lock()
	if c.cachedIP == ip && now.Before(c.expiresAt) {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	check := c.egressDevice
	if check == nil {
		check = defaultSubscriptionEgressDevice
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	device, err := check(ctx, ip)
	if err != nil || device == "" || (c.device != "" && device != c.device) {
		c.mu.Lock()
		if c.cachedIP == ip {
			c.cachedIP = netip.Addr{}
			c.expiresAt = time.Time{}
		}
		c.mu.Unlock()
		return errSubscriptionDestination
	}

	c.mu.Lock()
	c.cachedIP = ip
	c.expiresAt = now.Add(packetEgressVerifyTTL)
	c.mu.Unlock()
	return nil
}
