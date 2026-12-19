package daemon

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// managedConn releases dial-context resources exactly once when closed.
type managedConn struct {
	net.Conn
	once           sync.Once
	done           func()
	engineLifetime context.Context // nil for transports outside the engine
}

// Close closes the socket and releases its cancellation bridge on the first call.
func (c *managedConn) Close() error { err := c.Conn.Close(); c.once.Do(c.done); return err }

// Write prevents an idle TLS connection from sending a new query after its
// engine generation has been retired, even before its close callback runs.
func (c *managedConn) Write(p []byte) (int, error) {
	if c.engineLifetime != nil {
		if err := c.engineLifetime.Err(); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(p)
}

// dnsOutboundPrefix selects the kind of route tag compiled for this configuration.
func dnsOutboundPrefix(cfg *model.Config, id string) string {
	if cfg != nil {
		if cfg.SubscriptionByID(id) != nil {
			return compile.SubscriptionTagPrefix
		}
		for _, cn := range cfg.Connections {
			if cn.ID == id && (cn.Fallback != "" || cn.Disabled) {
				return compile.FailoverTagPrefix
			}
		}
	}
	return ""
}

type dnsDirectDial func(context.Context, string, string, string) (net.Conn, error)

type dnsQueryGenerationKey struct{}

func (d *Daemon) snapshotDNSQuery(ctx context.Context) context.Context {
	return context.WithValue(ctx, dnsQueryGenerationKey{}, d.eng.Generation())
}

// dnsDial follows a connection selector but rejects direct exits; direct DNS fallback
// uses the separate explicit resolver policy.
func (d *Daemon) dnsDial(id, tag string, direct dnsDirectDial) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if generation, ok := ctx.Value(fakeIPGenerationKey{}).(engine.Generation); ok {
			out, engCtx, found := generation.DNSOutbound(tag)
			return dialDNSOutbound(ctx, network, address, id, out, engCtx, found, direct)
		}
		gen, captured := ctx.Value(dnsQueryGenerationKey{}).(engine.Generation)
		if !captured {
			gen = d.eng.Generation()
		}
		out, engCtx, ok := d.eng.OutboundAt(tag, gen)
		return dialDNSOutbound(ctx, network, address, id, out, engCtx, ok, direct)
	}
}

// scopedDNSDial uses the query's captured generation on every attempt, including
// a TCP retry after a truncated UDP reply.
func (d *Daemon) scopedDNSDial(tag string, queryGeneration func(context.Context) engine.Generation, direct dnsDirectDial) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		out, engCtx, ok := d.eng.OutboundAt(tag, queryGeneration(ctx))
		return dialDNSOutbound(ctx, network, address, tag, out, engCtx, ok, direct)
	}
}

// dnsSelectorCanDial checks the fixed membership, not just the current leaf:
// reselection during a native dial must not reach direct or an opaque group.
func dnsSelectorCanDial(ctx context.Context, group adapter.OutboundGroup) bool {
	if group.Type() != "selector" {
		return false
	}
	manager := service.FromContext[adapter.OutboundManager](ctx)
	if manager == nil {
		return false
	}
	for _, tag := range group.All() {
		member, ok := manager.Outbound(tag)
		if !ok || member.Type() == "direct" || member.Tag() == model.TargetDirect {
			return false
		}
		if _, nested := member.(adapter.OutboundGroup); nested {
			return false
		}
	}
	return true
}

// dialDNSOutbound admits a route in its captured generation and hands the
// caller a connection whose lifetime is bound to that generation.
func dialDNSOutbound(ctx context.Context, network, address, id string, out adapter.Outbound, engCtx context.Context, ok bool, direct dnsDirectDial) (net.Conn, error) {
	if !ok {
		return nil, fmt.Errorf("DNS connection %s is not running", id)
	}
	leaf := stats.Resolve(out)
	if leaf == nil || leaf.Tag() == model.TargetDirect {
		return nil, fmt.Errorf("DNS: direct in connection chain, use an explicit fallback")
	}
	if direct != nil {
		if _, unresolved := leaf.(adapter.OutboundGroup); unresolved {
			return nil, fmt.Errorf("DNS connection %s has no tunnel selected", id)
		}
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	dctx, release := dnsOutboundDialContext(ctx, engCtx)
	dst := M.ParseSocksaddrHostPort(host, uint16(p))
	conn, detach, err := openDNSOutbound(dctx, engCtx, network, address, id, dst, out, leaf, direct)
	if err != nil {
		release()
		return nil, err
	}
	closeOnEngineStop := context.AfterFunc(engCtx, func() { _ = conn.Close() })
	return &managedConn{Conn: conn, engineLifetime: engCtx, done: func() {
		closeOnEngineStop()
		if detach != nil {
			detach()
		}
		release()
	}}, nil
}

// dnsOutboundDialContext keeps engine services available to the dial while
// forwarding query cancellation without binding the pooled socket to the query.
func dnsOutboundDialContext(ctx, engCtx context.Context) (context.Context, func()) {
	var dialCtx context.Context
	var cancel context.CancelFunc
	if deadline, ok := ctx.Deadline(); ok {
		dialCtx, cancel = context.WithDeadline(engCtx, deadline)
	} else {
		dialCtx, cancel = context.WithCancel(engCtx)
	}
	stop := context.AfterFunc(ctx, cancel)
	return dialCtx, func() {
		stop()
		cancel()
	}
}

// openDNSOutbound uses the original outbound for unguarded callers. A guarded
// dial uses the checked leaf unless the selector itself is safe to dial.
func openDNSOutbound(ctx, engCtx context.Context, network, address, id string, dst M.Socksaddr, out, leaf adapter.Outbound, direct dnsDirectDial) (net.Conn, func(), error) {
	if direct == nil {
		conn, err := out.DialContext(ctx, network, dst)
		return conn, nil, err
	}
	group, grouped := out.(adapter.OutboundGroup)
	native := grouped && dnsSelectorCanDial(engCtx, group)
	var conn net.Conn
	var err error
	switch {
	case native:
		// Native selector dials register the socket as internal, so a
		// subscription switch retires it without touching client flows.
		conn, err = out.DialContext(ctx, network, dst)
	case leaf.Type() == "direct":
		conn, err = direct(ctx, network, address, leaf.Tag())
	default:
		conn, err = leaf.DialContext(ctx, network, dst)
	}
	if err != nil || !grouped {
		return conn, nil, err
	}
	return claimDNSOutboundGroupConn(group, leaf, conn, id, native)
}

// claimDNSOutboundGroupConn tracks guarded leaf dials before checking whether
// reselection retired them. Native dials already registered the connection.
func claimDNSOutboundGroupConn(group adapter.OutboundGroup, leaf adapter.Outbound, conn net.Conn, id string, native bool) (net.Conn, func(), error) {
	var detach func()
	if !native {
		detach = group.AttachConnection(conn)
	}
	if stats.Resolve(group) == leaf {
		return conn, detach, nil
	}
	_ = conn.Close()
	if detach != nil {
		detach()
	}
	return nil, nil, fmt.Errorf("DNS connection %s changed during dial", id)
}

// dnsConfig translates validated DNS policy into frontend transports and fallback behavior.
func (d *Daemon) dnsConfig(cfg model.DNS, routes *model.Config) dnsfront.Config {
	c := dnsfront.Config{Listen: cfg.Listen, Timeout: 5 * time.Second, Bootstrap: cfg.Bootstrap, RequireBootstrap: cfg.Route != "", Route: cfg.Route, Log: d.log}
	for _, raw := range cfg.Upstreams {
		u, _ := model.ParseUpstream(raw)
		c.Upstreams = append(c.Upstreams, u)
		if raw == cfg.ClientIPUpstream && raw != "" {
			c.ClientIPUpstream = &u
		}
	}
	if cfg.Route == "" {
		c.Fallback = cfg.Fallback
	}
	if cfg.Route == "connection" {
		c.DialContext = d.dnsDial(cfg.Connection, dnsOutboundPrefix(routes, cfg.Connection)+cfg.Connection, dnsVPNDialer(routes, cfg))
		c.Route = "connection:" + cfg.Connection
		c.DirectFallback = cfg.Failure == "direct"
	}
	return c
}

// dnsUDPFallbackEndpoint is used only for client listeners and explicit checks,
// never for generic service or protected DNS resolution.
func dnsUDPFallbackEndpoint(cfg model.DNS) netip.AddrPort {
	if cfg.Route != "connection" || cfg.Failure != "direct" || cfg.UDPFallback == "" {
		return netip.AddrPort{}
	}
	ip, _ := netip.ParseAddrPort(cfg.UDPFallback)
	return ip
}

func scopedDNSListen(cfg *model.Config) string {
	if cfg != nil && cfg.OpenWrtScope != nil {
		return cfg.OpenWrtScope.DNSListen
	}
	return ""
}
