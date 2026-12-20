package geosrs

import (
	"context"
	"crypto/tls"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// managedConn releases dial-context resources exactly once when closed.
type managedConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *managedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.done)
	return err
}

// DownloadRouteID returns the configured GeoIP download target ID (connection or
// subscription), or empty when downloads use the direct route.
func DownloadRouteID(c *model.Config) string {
	if c == nil || c.GeoIP.DownloadVia == model.TargetDirect {
		return ""
	}
	return c.GeoIP.DownloadVia
}

// DownloadChanged reports whether the applied download route, its DNS inputs,
// or configured database sources changed between prev and next.
func DownloadChanged(prev, next *model.Config) bool {
	nextID := DownloadRouteID(next)
	if prev == nil || DownloadRouteID(prev) != nextID {
		return true
	}
	if nextID != "" {
		if !downloadRouteEqual(prev, next) || !slices.Equal(prev.DNS.Upstreams, next.DNS.Upstreams) || !maps.Equal(prev.DNS.Bootstrap, next.DNS.Bootstrap) {
			return true
		}
	}
	return DownloadSourcesChanged(prev.GeoIP.Databases, next.GeoIP.Databases)
}

func downloadRouteEqual(prev, next *model.Config) bool {
	a, errA := prev.GeoIPDownloadRoute()
	b, errB := next.GeoIPDownloadRoute()
	if errA != nil || errB != nil {
		return false
	}
	switch {
	case a.Connection != nil && b.Connection != nil:
		return DownloadConnectionEqual(a.Connection, b.Connection)
	case a.Subscription != nil && b.Subscription != nil:
		return downloadSubscriptionEqual(prev, a.Subscription, next, b.Subscription)
	default:
		return false
	}
}

func downloadSubscriptionEqual(prev *model.Config, a *model.Subscription, next *model.Config, b *model.Subscription) bool {
	if a.ID != b.ID || a.Disabled != b.Disabled || a.Mode != b.Mode ||
		a.Selected != b.Selected || a.SelectionRequired != b.SelectionRequired ||
		!slices.Equal(a.ManualBackups, b.ManualBackups) {
		return false
	}
	prevMembers := subscriptionMemberConnections(prev, a.ID)
	nextMembers := subscriptionMemberConnections(next, b.ID)
	if len(prevMembers) != len(nextMembers) {
		return false
	}
	for i := range prevMembers {
		if !DownloadConnectionEqual(prevMembers[i], nextMembers[i]) {
			return false
		}
	}
	return true
}

func subscriptionMemberConnections(c *model.Config, id string) []*model.Connection {
	var out []*model.Connection
	for i := range c.Connections {
		if c.Connections[i].Subscription == id {
			out = append(out, &c.Connections[i])
		}
	}
	return out
}

// DownloadSourcesChanged reports whether the identity or source location of any
// database changed. Enablement, order, and display names do not trigger a change.
func DownloadSourcesChanged(prev, next []model.GeoIPDatabase) bool {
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

// DownloadConnectionEqual compares the dial identity of two connections while
// ignoring the display-only Name field.
func DownloadConnectionEqual(a, b *model.Connection) bool {
	if a == nil || b == nil {
		return a == b
	}
	ac, bc := *a, *b
	ac.Name, bc.Name = "", ""
	return reflect.DeepEqual(ac, bc)
}

// NewDirectClient returns an HTTP client bound to lifetime that preserves
// proxy, TLS, and redirect behavior without sharing a pooled transport across
// policy changes.
func NewDirectClient(lifetime context.Context, base *http.Client) (*http.Client, func()) {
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
	if tr.DialContext == nil && tr.Dial == nil { //nolint:staticcheck // Preserve caller-supplied legacy Transport.Dial callbacks.
		tr.DialContext = (&net.Dialer{}).DialContext
	}
	tr.DialContext = scopeDirectDial(lifetime, tr.DialContext, tr.Dial, false)         //nolint:staticcheck // Preserve caller-supplied legacy Transport.Dial callbacks.
	tr.DialTLSContext = scopeDirectDial(lifetime, tr.DialTLSContext, tr.DialTLS, true) //nolint:staticcheck // Preserve caller-supplied legacy Transport.DialTLS callbacks.
	client := *base
	client.Transport = tr
	return &client, tr.CloseIdleConnections
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

func scopeDirectDial(lifetime context.Context, dial dialFunc, legacy func(string, string) (net.Conn, error), tlsConn bool) dialFunc {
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

// NewOutboundClient constructs an isolated HTTP client that dials both
// encrypted DNS upstreams and HTTPS destinations through out, bound to lifetime
// and engineCtx.
func NewOutboundClient(lifetime, engineCtx context.Context, out adapter.Outbound, bound bool, cfg dnsfront.Config, timeout time.Duration) (*http.Client, func()) {
	dialIP := func(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
		return DialIP(ctx, lifetime, engineCtx, out, bound, ip, port)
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
			return DialHost(lookupCtx, resolver, host, func(ip netip.Addr) (net.Conn, error) {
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

// DNSConfig extracts encrypted DoH/DoT upstreams from policy whose numeric or
// bootstrapped address is dialable under bound.
func DNSConfig(policy model.DNS, bound bool) dnsfront.Config {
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
		if ip, err := netip.ParseAddr(host); err == nil && DialableIP(ip, bound) {
			cfg.Upstreams = append(cfg.Upstreams, u)
		}
	}
	return cfg
}

// DialableIP reports whether ip is permitted for an outbound GeoIP download.
func DialableIP(ip netip.Addr, bound bool) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	// sing's interface bind deliberately skips loopback and multicast. They
	// must not silently escape a router-interface download route.
	return (!bound || !N.IsVirtual(ip)) && (ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast() || ip.IsLoopback())
}

// DialIP dials ip:port through out, binding both the dial and returned socket
// to ctx, lifetime, and engineCtx.
func DialIP(ctx, lifetime, engineCtx context.Context, out adapter.Outbound, bound bool, ip netip.Addr, port uint16) (net.Conn, error) {
	if port == 0 || !DialableIP(ip, bound) {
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

// DialHost resolves host via resolver (A then AAAA) and dials candidate
// addresses in wire order until one succeeds.
func DialHost(ctx context.Context, resolver *dnsfront.Server, host string, dial func(netip.Addr) (net.Conn, error)) (net.Conn, error) {
	var dnsErr, dialErr error
	name := dns.Fqdn(strings.ToLower(host))
	for _, kind := range [...]uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg)
		q.SetQuestion(name, kind)
		r, _ := resolver.ResolveRaw(ctx, q)
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		if !UsableDNSAnswer(q.Question[0], r) {
			dnsErr = fmt.Errorf("GeoIP DNS lookup for %s did not return a usable %s answer (%s)", host, dns.TypeToString[kind], dns.RcodeToString[r.Rcode])
			continue
		}
		for _, address := range AnswerIPs(q.Question[0], r.Answer) {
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

// UsableDNSAnswer requires a complete non-truncated success echoing the exact question.
func UsableDNSAnswer(q dns.Question, r *dns.Msg) bool {
	return r.Rcode == dns.RcodeSuccess && !r.Truncated && len(r.Question) == 1 && r.Question[0] == q
}

// AnswerIPs extracts deduplicated addresses along the question's CNAME chain,
// bounding both alias depth and candidate count.
func AnswerIPs(q dns.Question, answer []dns.RR) []netip.Addr {
	for range min(len(answer)+1, 16) {
		ips, alias := answerAtName(q, answer)
		if alias == "" {
			return ips
		}
		q.Name = alias
	}
	return nil
}

// answerAtName scans one owner in wire order, stopping once its candidate budget is full.
func answerAtName(q dns.Question, answer []dns.RR) ([]netip.Addr, string) {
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
		if a := recordIP(rr); a.IsValid() && !slices.Contains(ips, a) {
			ips = append(ips, a)
			if len(ips) == 16 {
				break
			}
		}
	}
	return ips, alias
}

// recordIP converts only address records and normalizes mapped IPv4 for deduplication.
func recordIP(rr dns.RR) netip.Addr {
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
