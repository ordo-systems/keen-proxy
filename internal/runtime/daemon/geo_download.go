package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	errGeoSuperseded   = errors.New("IP database update canceled: applied download route or sources changed")
	errGeoEngineClosed = errors.New("IP database update canceled: selected connection stopped")
)

// geoUpdate identifies one store reservation, including all of its transport
// work. Apply replaces it under d.mu before any superseded files can publish.
type geoUpdate struct {
	ctx       context.Context
	cancel    context.CancelCauseFunc
	engineCtx context.Context
	close     func()
}

func geoDownloadID(c *model.Config) string {
	if c == nil || c.GeoIP.DownloadVia == model.TargetDirect {
		return ""
	}
	return c.GeoIP.DownloadVia
}

func geoDownloadChanged(prev, next *model.Config) bool {
	nextID := geoDownloadID(next)
	if prev == nil || geoDownloadID(prev) != nextID {
		return true
	}
	if nextID != "" {
		a, _ := prev.GeoIPDownloadConnection()
		b, _ := next.GeoIPDownloadConnection()
		if !geoDownloadConnectionEqual(a, b) || !slices.Equal(prev.DNS.Upstreams, next.DNS.Upstreams) || !maps.Equal(prev.DNS.Bootstrap, next.DNS.Bootstrap) {
			return true
		}
	}
	return geoDownloadSourcesChanged(prev.GeoIP.Databases, next.GeoIP.Databases)
}

// Enablement, order and names do not change the source of a download.
// In particular, a manual update may finish after enabling that database.
func geoDownloadSourcesChanged(prev, next []model.GeoIPDatabase) bool {
	if slices.Equal(prev, next) {
		return false
	}
	if len(prev) != len(next) {
		return true
	}
	for _, a := range prev {
		if !slices.ContainsFunc(next, func(b model.GeoIPDatabase) bool {
			return a.ID == b.ID && a.URL == b.URL && a.File == b.File
		}) {
			return true
		}
	}
	return false
}

// geoDownloadConnectionEqual compares the dial a selected connection carries.
// Name is display-only, so renaming it must not cancel an in-flight download;
// every other field, including credentials, still identifies the real route.
// The copies keep the comparison from mutating the applied configuration.
func geoDownloadConnectionEqual(a, b *model.Connection) bool {
	if a == nil || b == nil {
		return a == b
	}
	ac, bc := *a, *b
	ac.Name, bc.Name = "", ""
	return reflect.DeepEqual(ac, bc)
}

func (d *Daemon) cancelGeoUpdateLocked(cause error) {
	if a := d.geoUpdate; a != nil {
		a.cancel(cause)
		d.geoUpdate = nil
	}
}

func (d *Daemon) geoUpdateErrorLocked(a *geoUpdate) error {
	if err := context.Cause(a.ctx); err != nil {
		return err
	}
	if d.closed || d.runCtx != nil && d.runCtx.Err() != nil {
		return context.Canceled
	}
	if d.geoUpdate != a {
		return errGeoSuperseded
	}
	if a.engineCtx != nil && a.engineCtx.Err() != nil {
		return errGeoEngineClosed
	}
	return nil
}

// openGeoClientLocked binds HTTP to one applied attempt. A disabled profile
// ID can name a compiler-generated relay; never use that relay or its selector.
func (d *Daemon) openGeoClientLocked(a *geoUpdate, cfg *model.Config) (*http.Client, error) {
	if err := d.geoUpdateErrorLocked(a); err != nil {
		return nil, err
	}
	base := d.geoStore.Client
	if geoDownloadID(cfg) == "" {
		client, closeClient := newGeoDirectClient(a.ctx, base)
		a.close = closeClient
		return client, nil
	}
	cn, err := cfg.GeoIPDownloadConnection()
	if err != nil {
		return nil, err
	}
	if cn.Disabled {
		return nil, fmt.Errorf("GeoIP download connection %q is disabled", cn.ID)
	}
	out, engCtx, ok := d.geoDownloadOutboundLocked(cn.ID)
	if !ok {
		return nil, fmt.Errorf("GeoIP download connection %q is not running", cn.ID)
	}
	bound := cn.Type == model.ConnSingBox && cn.Outbound["type"] == model.TargetDirect
	if out.Tag() != cn.ID || (out.Type() == model.TargetDirect) != bound || out.Type() == model.TargetBlock ||
		out.Type() == "selector" || out.Type() == "urltest" || !slices.Contains(out.Network(), N.NetworkTCP) {
		return nil, fmt.Errorf("GeoIP download connection %q is not a running standalone TCP exit", cn.ID)
	}

	// Use configured trust roots, never the default client's proxy/dial hooks.
	dnsCfg := geoDNSConfig(cfg.DNS, bound)
	dnsCfg.Log = d.log
	if tr, ok := base.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
		dnsCfg.TLSRoots = tr.TLSClientConfig.RootCAs
	}
	client, closeClient := newGeoClient(a.ctx, engCtx, out, bound, dnsCfg, base.Timeout)
	a.engineCtx = engCtx
	stopEngine := context.AfterFunc(engCtx, func() { a.cancel(errGeoEngineClosed) })
	a.close = func() { stopEngine(); closeClient() }
	return client, nil
}

// geoDownloadOutboundLocked exposes only the selected outbound of a ready runtime.
func (d *Daemon) geoDownloadOutboundLocked(tag string) (adapter.Outbound, context.Context, bool) {
	if d.startupBlocked != nil || d.rollbackPending != nil || d.dependenciesPending {
		return nil, nil, false
	}
	return d.eng.Outbound(tag)
}

// newGeoDirectClient retains normal proxy, TLS and redirect behavior, but never
// shares the default transport's detached dials or pool across policy changes.
func newGeoDirectClient(lifetime context.Context, base *http.Client) (*http.Client, func()) {
	rt := base.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	standard, ok := rt.(*http.Transport)
	if !ok {
		// Nonstandard injected transports own cancellation via Request.Context.
		return base, nil
	}
	tr := standard.Clone()
	if tr.DialContext == nil && tr.Dial == nil {
		tr.DialContext = (&net.Dialer{}).DialContext
	}
	tr.DialContext = scopeGeoDirectDial(lifetime, tr.DialContext, tr.Dial, false)
	tr.DialTLSContext = scopeGeoDirectDial(lifetime, tr.DialTLSContext, tr.DialTLS, true)
	client := *base
	client.Transport = tr
	return &client, tr.CloseIdleConnections
}

type geoDialFunc func(context.Context, string, string) (net.Conn, error)

func scopeGeoDirectDial(lifetime context.Context, dial geoDialFunc, legacy func(string, string) (net.Conn, error), tlsConn bool) geoDialFunc {
	if dial == nil && legacy == nil {
		return nil
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if err := context.Cause(lifetime); err != nil {
			return nil, err
		}
		dctx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(lifetime, cancel)
		release := func() { stop(); cancel() }
		var conn net.Conn
		var err error
		if dial == nil {
			conn, err = legacy(network, address)
		} else {
			conn, err = dial(dctx, network, address)
		}
		if err != nil || conn == nil {
			release()
			return conn, err
		}
		if err := context.Cause(lifetime); err != nil {
			conn.Close()
			release()
			return nil, err
		}
		closeOnCancel := context.AfterFunc(dctx, func() { conn.Close() })
		if tlsConn {
			// net/http uses the concrete *tls.Conn for ALPN. Keep it intact;
			// the attempt lifetime still closes the connection.
			return conn, nil
		}
		return &managedConn{Conn: conn, done: func() { closeOnCancel(); release() }}, nil
	}
}

// newGeoClient isolates update traffic from environment proxies and LAN DNS
// policy. Only the applied encrypted upstreams that can dial an IP participate.
func newGeoClient(lifetime, engineCtx context.Context, out adapter.Outbound, bound bool, cfg dnsfront.Config, timeout time.Duration) (*http.Client, func()) {
	dialIP := func(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
		return geoDialIP(ctx, lifetime, engineCtx, out, bound, ip, port)
	}
	cfg.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ip, err := netip.ParseAddrPort(address)
		if network != N.NetworkTCP || err != nil {
			return nil, fmt.Errorf("GeoIP DNS requires a numeric TCP destination")
		}
		return dialIP(ctx, ip.Addr(), ip.Port())
	}
	resolver := dnsfront.New(cfg)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != N.NetworkTCP {
				return nil, fmt.Errorf("GeoIP HTTPS requires TCP")
			}
			if err := context.Cause(lifetime); err != nil {
				return nil, err
			}
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			p, err := strconv.ParseUint(port, 10, 16)
			if err != nil {
				return nil, err
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				return dialIP(ctx, ip, uint16(p))
			}
			if len(cfg.Upstreams) == 0 {
				return nil, geoip.ErrRouteResolver
			}
			// net/http dials can outlive a canceled request. Bind resolution and
			// every subsequent socket explicitly to the update lifetime too.
			lookupCtx, cancel := context.WithCancel(ctx)
			stop := context.AfterFunc(lifetime, cancel)
			defer func() { stop(); cancel() }()
			return geoDialHost(lookupCtx, resolver, host, func(ip netip.Addr) (net.Conn, error) {
				return dialIP(ctx, ip, uint16(p))
			})
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        8,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     &tls.Config{RootCAs: cfg.TLSRoots, MinVersion: tls.VersionTLS12},
	}
	client := geoip.NewClient(timeout)
	client.Transport = tr
	return client, func() { resolver.CloseIdle(); tr.CloseIdleConnections() }
}

func geoDNSConfig(policy model.DNS, bound bool) dnsfront.Config {
	cfg := dnsfront.Config{Bootstrap: policy.Bootstrap, RequireBootstrap: true, Timeout: 5 * time.Second}
	for _, raw := range policy.Upstreams {
		u, err := model.ParseUpstream(raw)
		if err != nil || u.Port == 0 || u.Kind != model.UpstreamHTTPS && u.Kind != model.UpstreamTLS {
			continue
		}
		host := u.Host
		if pin := policy.Bootstrap[host]; pin != "" {
			host = pin
		}
		if ip, err := netip.ParseAddr(host); err == nil && geoDialableIP(ip, bound) {
			cfg.Upstreams = append(cfg.Upstreams, u)
		}
	}
	return cfg
}

func geoDialableIP(ip netip.Addr, bound bool) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	// sing's interface bind deliberately skips loopback and multicast. They
	// must not silently escape a router-interface download route.
	return (!bound || !N.IsVirtual(ip)) && (ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast() || ip.IsLoopback())
}

func geoDialIP(ctx, lifetime, engineCtx context.Context, out adapter.Outbound, bound bool, ip netip.Addr, port uint16) (net.Conn, error) {
	if port == 0 || !geoDialableIP(ip, bound) {
		return nil, geoip.ErrRouteDestination
	}
	if err := context.Cause(lifetime); err != nil {
		return nil, err
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	// Start from the engine context: some protocols look up sing-box services
	// through it. The attempt owns both the dial and the established socket.
	dctx, cancel := context.WithCancel(engineCtx)
	stopDial := context.AfterFunc(ctx, cancel)
	stopUpdate := context.AfterFunc(lifetime, cancel)
	release := func() { stopDial(); stopUpdate(); cancel() }
	if err := dctx.Err(); err != nil {
		release()
		return nil, err
	}
	conn, err := out.DialContext(dctx, N.NetworkTCP, M.SocksaddrFrom(ip.Unmap(), port))
	if err != nil {
		release()
		return nil, err
	}
	if err := context.Cause(dctx); err != nil {
		conn.Close()
		release()
		return nil, err
	}
	stopConn := context.AfterFunc(dctx, func() { conn.Close() })
	return &managedConn{Conn: conn, done: func() { stopConn(); release() }}, nil
}

func geoDialHost(ctx context.Context, resolver *dnsfront.Server, host string, dial func(netip.Addr) (net.Conn, error)) (net.Conn, error) {
	var dnsErr, dialErr error
	name := dns.Fqdn(strings.ToLower(host))
	for _, kind := range [...]uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg)
		q.SetQuestion(name, kind)
		r, _ := resolver.ResolveRaw(ctx, q)
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		if !geoUsableDNSAnswer(q.Question[0], r) {
			dnsErr = fmt.Errorf("GeoIP DNS lookup for %s did not return a usable %s answer (%s)", host, dns.TypeToString[kind], dns.RcodeToString[r.Rcode])
			continue
		}
		for _, address := range geoAnswerIPs(q.Question[0], r.Answer) {
			conn, err := dial(address)
			if err == nil {
				return conn, nil
			}
			dialErr = err
		}
	}
	if dialErr != nil {
		return nil, dialErr
	}
	if dnsErr != nil {
		return nil, dnsErr
	}
	return nil, fmt.Errorf("GeoIP DNS returned no addresses for %s", host)
}

// geoUsableDNSAnswer requires a complete success that echoes the exact question.
func geoUsableDNSAnswer(q dns.Question, r *dns.Msg) bool {
	return r.Rcode == dns.RcodeSuccess && !r.Truncated && len(r.Question) == 1 && r.Question[0] == q
}

// geoAnswerIPs accepts addresses from the question's own alias chain, not
// unrelated glue. Bound the number of aliases and candidate sockets per name.
func geoAnswerIPs(q dns.Question, answer []dns.RR) []netip.Addr {
	for range min(len(answer)+1, 16) {
		ips, alias := geoAnswerAtName(q, answer)
		if alias == "" {
			return ips
		}
		q.Name = alias
	}
	return nil
}

// geoAnswerAtName scans one owner in wire order, stopping once its candidate budget is full.
func geoAnswerAtName(q dns.Question, answer []dns.RR) ([]netip.Addr, string) {
	var ips []netip.Addr
	alias := ""
	for _, rr := range answer {
		h := rr.Header()
		if h.Class != q.Qclass || !strings.EqualFold(q.Name, h.Name) {
			continue
		}
		if cn, ok := rr.(*dns.CNAME); ok {
			alias = cn.Target
			continue
		}
		if h.Rrtype != q.Qtype {
			continue
		}
		if a := geoRecordIP(rr); a.IsValid() && !slices.Contains(ips, a) {
			ips = append(ips, a)
			if len(ips) == 16 {
				break
			}
		}
	}
	return ips, alias
}

// geoRecordIP converts only address records and normalizes mapped IPv4 for deduplication.
func geoRecordIP(rr dns.RR) netip.Addr {
	var ip net.IP
	switch rr := rr.(type) {
	case *dns.A:
		ip = rr.A
	case *dns.AAAA:
		ip = rr.AAAA
	}
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap()
}
