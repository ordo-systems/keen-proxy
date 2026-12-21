package daemon

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func dnsTestConnectProxy(t *testing.T, upstream net.Addr, connects *atomic.Int32) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				if r.Method != "CONNECT" {
					return
				}
				connects.Add(1)
				remote, err := net.Dial("tcp", upstream.String())
				if err != nil {
					return
				}
				defer remote.Close()
				io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
				go io.Copy(remote, conn)
				io.Copy(conn, remote)
			}()
		}
	}()
	return ln, ln.Addr().(*net.TCPAddr).Port
}

func TestEncryptedDNSThroughEngineOutbound(t *testing.T) {
	t.Run("HTTP1", func(t *testing.T) { testEncryptedDNSThroughEngineOutbound(t, false) })
	t.Run("HTTP2", func(t *testing.T) { testEncryptedDNSThroughEngineOutbound(t, true) })
}

func TestCheckDNSActiveCoreReadiness(t *testing.T) {
	var accepts, connects atomic.Int32
	// The DNS destination is the proxy fixture itself. The proxy never forwards
	// and records the CONNECT before completing the synchronous DoT dial.
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := r.Context().Value(http.LocalAddrContextKey).(net.Addr).String()
		if assert.Equal(t, http.MethodConnect, r.Method, "proxy request method") &&
			assert.Equal(t, want, r.RequestURI, "proxy request URI") {
			connects.Add(1)
		}
		http.Error(w, "fixture refuses CONNECT", http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)
	addr := proxy.Listener.Addr().(*net.TCPAddr)
	require.True(t, addr.IP.Equal(net.IPv4(127, 0, 0, 1)), "proxy fixture must bind IPv4 loopback")
	proxy.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			accepts.Add(1)
		}
	}
	proxy.Start()

	profile := map[string]any{"type": "http", "server": "127.0.0.1", "server_port": addr.Port}
	cfg := &model.Config{
		Connections: []model.Connection{{ID: "vpn", Type: model.ConnSingBox, Outbound: profile}},
		DNS: model.DNS{Route: "connection", Connection: "vpn", Failure: "strict",
			Upstreams: []string{"tls://" + addr.String()}},
	}
	cfg.Defaults()
	raw, err := json.Marshal(map[string]any{"outbounds": []map[string]any{{
		"type": "http", "tag": "vpn", "server": "127.0.0.1", "server_port": addr.Port,
	}}})
	require.NoError(t, err)
	d := &Daemon{cfg: cfg, log: slog.Default()}
	d.live.Store(cfg)
	_, err = d.eng.Apply(raw)
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.eng.Close() })
	generation := d.eng.Generation()
	_, _, ok := d.eng.OutboundAt("vpn", generation)
	require.True(t, ok, "fixture tunnel is not present in the running engine")

	probe := func(t *testing.T, wantHits int32) {
		t.Helper()
		beforeAccepts, beforeConnects := accepts.Load(), connects.Load()
		got, err := d.CheckDNS(t.Context(), cfg.Clone())
		gotAccepts, gotConnects := accepts.Load()-beforeAccepts, connects.Load()-beforeConnects
		t.Logf("rcode=%s, proxy accepts=%d, CONNECT requests=%d", dns.RcodeToString[got.RCode], gotAccepts, gotConnects)
		require.NoError(t, err, "check = %+v", got)
		require.Equal(t, dns.RcodeServerFailure, got.RCode, "check = %+v", got)
		require.Equal(t, "SERVFAIL", got.Error, "check = %+v", got)
		require.Empty(t, got.Route, "check = %+v", got)
		require.Equal(t, wantHits, gotAccepts, "proxy accepts")
		require.Equal(t, wantHits, gotConnects, "proxy CONNECTs")
		require.True(t, d.eng.Generation() == generation, "engine generation")
	}
	if !t.Run("ready", func(t *testing.T) { probe(t, 1) }) {
		return
	}
	for _, tc := range []struct {
		name  string
		block func()
	}{
		{"startup", func() { d.apply.startupBlocked = make(chan struct{}) }},
		{"rollback", func() { d.apply.rollbackPending = cfg }},
		{"dependencies", func() { d.dependenciesPending = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("blocked", func(t *testing.T) {
				d.mu.Lock()
				startup, rollback, dependencies := d.apply.startupBlocked, d.apply.rollbackPending, d.dependenciesPending
				tc.block()
				d.mu.Unlock()
				t.Cleanup(func() {
					d.mu.Lock()
					d.apply.startupBlocked, d.apply.rollbackPending, d.dependenciesPending = startup, rollback, dependencies
					d.mu.Unlock()
				})
				probe(t, 0)
			})
			t.Run("restored", func(t *testing.T) { probe(t, 1) })
		})
	}
}

func testEncryptedDNSThroughEngineOutbound(t *testing.T, http2 bool) {
	var upstreamQueries atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamQueries.Add(1)
		assert.Equal(t, http2, r.ProtoMajor == 2, "unexpected DoH protocol %s", r.Proto)
		raw, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		assert.NoError(t, q.Unpack(raw), "bad DNS")
		m := new(dns.Msg)
		m.SetReply(q)
		raw, _ = m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(raw)
	}))
	upstream.EnableHTTP2 = http2
	upstream.StartTLS()
	defer upstream.Close()
	var connects, secondConnects atomic.Int32
	ln, p := dnsTestConnectProxy(t, upstream.Listener.Addr(), &connects)
	_, p2 := dnsTestConnectProxy(t, upstream.Listener.Addr(), &secondConnects)
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Connections: []model.Connection{{ID: "vpn", Type: model.ConnSingBox, Outbound: map[string]any{"type": "http", "server": "127.0.0.1", "server_port": p}}}}
	cfg.Defaults()
	host := upstream.Certificate().DNSNames[0]
	_, tlsPort, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	cfg.DNS.Route = "connection"
	cfg.DNS.Connection = "vpn"
	cfg.DNS.Failure = "strict"
	cfg.DNS.Upstreams = []string{"https://" + net.JoinHostPort(host, tlsPort) + "/dns-query"}
	cfg.DNS.Bootstrap = map[string]string{host: "127.0.0.1"}
	d.live.Store(cfg)
	raw, _ := json.Marshal(map[string]any{"outbounds": []map[string]any{
		{"type": "http", "tag": "vpn", "server": "127.0.0.1", "server_port": p},
		{"type": "http", "tag": "vpn-2", "server": "127.0.0.1", "server_port": p2},
		{"type": "selector", "tag": compile.SubscriptionTagPrefix + "feed", "outbounds": []string{"vpn", "vpn-2"}, "interrupt_exist_connections": false},
	}})
	_, err := d.eng.Apply(raw)
	require.NoError(t, err)
	defer d.eng.Close()
	c := d.dnsConfig(cfg.DNS, cfg)
	c.TLSRoots = x509.NewCertPool()
	c.TLSRoots.AddCert(upstream.Certificate())
	resolver := dnsfront.New(c)
	defer resolver.CloseIdle()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	r, _ := resolver.ResolveRaw(context.Background(), q)
	require.Equal(t, dns.RcodeSuccess, r.Rcode, "response=%v, connects=%d", r, connects.Load())
	require.Equal(t, int32(1), connects.Load(), "response=%v", r)
	// During activation the new frontend must use the newly compiled selector
	// even before the corresponding configuration is published to d.live.
	next := cfg.Clone()
	next.Subscriptions = []model.Subscription{{ID: "feed", URL: "https://provider.example/sub", Mode: model.SubscriptionAuto}}
	next.Connections[0].Subscription = "feed"
	next.Connections = append(next.Connections, model.Connection{
		ID: "vpn-2", Type: model.ConnSingBox, Subscription: "feed",
		Outbound: map[string]any{"type": "http", "server": "127.0.0.1", "server_port": p2},
	})
	next.DNS.Connection = "feed"
	d.cfg = next
	subDNS := d.dnsListenerConfig()
	subDNS.Listen = "127.0.0.1:0"
	subDNS.TLSRoots = c.TLSRoots
	subResolver := dnsfront.New(subDNS)
	defer subResolver.Close()
	require.NoError(t, subResolver.Start())
	d.dnsAdmission.Resume()
	queryLive := func(name string) {
		t.Helper()
		query := new(dns.Msg).SetQuestion(name, dns.TypeA)
		resp, _, err := (&dns.Client{Timeout: 2 * time.Second}).ExchangeContext(t.Context(), query, subResolver.Addr())
		require.NoError(t, err, "live DNS query %s", name)
		require.Equal(t, dns.RcodeSuccess, resp.Rcode, "live DNS query %s: %v", name, resp)
	}
	queryLive("selector-first.example.")
	queryLive("selector-warm.example.")
	require.Equal(t, int32(2), connects.Load(), "expected a warm pool on the original subscription member")
	require.Equal(t, int32(0), secondConnects.Load(), "expected a warm pool on the original subscription member")
	require.True(t, d.eng.Select(compile.SubscriptionTagPrefix+"feed", "vpn-2"), "could not select the second subscription member")
	queryLive("selector-switched.example.")
	require.Equal(t, int32(2), connects.Load(), "live DNS did not follow subscription reselection")
	require.Equal(t, int32(1), secondConnects.Load(), "live DNS did not follow subscription reselection")
	// With the pool warm, replacing the engine must not reuse the previous
	// TLS socket or send the new query through an unchecked named direct.
	pooled := new(dns.Msg).SetQuestion("warm.example.", dns.TypeA)
	r, _ = resolver.ResolveRaw(t.Context(), pooled)
	require.Equal(t, dns.RcodeSuccess, r.Rcode, "the DoH pool did not reuse the original proxy connection: %v", r)
	require.Equal(t, int32(2), connects.Load(), "the DoH pool did not reuse the original proxy connection: %v", r)
	staleQuery := d.snapshotDNSQuery(t.Context())
	priorQueries := upstreamQueries.Load()
	_, err = d.eng.Apply([]byte(`{"outbounds":[{"type":"direct","tag":"vpn"}]}`))
	require.NoError(t, err)
	for _, ctx := range []context.Context{staleQuery, t.Context()} {
		fresh := new(dns.Msg).SetQuestion("new-generation.example.", dns.TypeA)
		r, _ := resolver.ResolveRaw(ctx, fresh)
		require.Equal(t, dns.RcodeServerFailure, r.Rcode, "retired or unchecked outbound carried a new DoH query: %v", r)
		require.Equal(t, priorQueries, upstreamQueries.Load(), "retired or unchecked outbound carried a new DoH query: %v", r)
	}
	_, err = d.eng.Apply(raw)
	require.NoError(t, err)
	// With the same bootstrap destination reachable directly, a dead proxy still
	// must cause strict failure, proving it cannot silently dial the destination.
	ln.Close()
	resolver.CloseIdle()
	resolver = dnsfront.New(c)
	defer resolver.CloseIdle()
	r, _ = resolver.ResolveRaw(context.Background(), q)
	require.Equal(t, dns.RcodeServerFailure, r.Rcode, "strict bypassed dead outbound")
	// Disabling the configured profile leaves strict DNS blocked even though the
	// trusted upstream remains directly reachable.
	cfg.Connections[0].Disabled = true
	out, err := compile.Compile(compile.Input{Config: cfg})
	require.NoError(t, err)
	var compiled map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(out.SingBox, &compiled))
	raw, err = json.Marshal(map[string]json.RawMessage{"outbounds": compiled["outbounds"]})
	require.NoError(t, err)
	_, err = d.eng.Apply(raw)
	require.NoError(t, err)
	resolver.CloseIdle()
	c = d.dnsConfig(cfg.DNS, cfg)
	c.TLSRoots = x509.NewCertPool()
	c.TLSRoots.AddCert(upstream.Certificate())
	resolver = dnsfront.New(c)
	defer resolver.CloseIdle()
	r, _ = resolver.ResolveRaw(context.Background(), q)
	require.Equal(t, dns.RcodeServerFailure, r.Rcode, "strict bypassed disabled outbound: %v", r)
	require.Equal(t, int32(2), connects.Load(), "strict bypassed disabled outbound: %v", r)
}

// DNS dial fixtures implement only the boundary methods a stream dial can use.
// Neither the outbound nor the connection opens a socket.
type dnsDialFixtureOutbound struct {
	adapter.Outbound
	tag, kind string
	dial      func(context.Context, string, M.Socksaddr) (net.Conn, error)
}

func (o *dnsDialFixtureOutbound) Tag() string  { return o.tag }
func (o *dnsDialFixtureOutbound) Type() string { return o.kind }
func (o *dnsDialFixtureOutbound) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	if o.dial == nil {
		return nil, errors.New("unexpected fixture dial")
	}
	return o.dial(ctx, network, dst)
}

type dnsDialFixtureGroup struct {
	*dnsDialFixtureOutbound
	selected adapter.Outbound
	members  []string
	attach   func(io.Closer) func()
}

func (g *dnsDialFixtureGroup) Selected(string) adapter.Outbound { return g.selected }
func (g *dnsDialFixtureGroup) All() []string                    { return g.members }
func (g *dnsDialFixtureGroup) AttachConnection(c io.Closer) func() {
	if g.attach == nil {
		return nil
	}
	return g.attach(c)
}

type dnsDialFixtureManager struct {
	adapter.OutboundManager
	members map[string]adapter.Outbound
}

func (m dnsDialFixtureManager) Outbound(tag string) (adapter.Outbound, bool) {
	out, ok := m.members[tag]
	return out, ok
}

type dnsDialFixtureConn struct {
	net.Conn
	closes   atomic.Int32
	writes   int
	closeErr error
	closed   chan struct{}
}

func (c *dnsDialFixtureConn) Close() error {
	if c.closes.Add(1) == 1 && c.closed != nil {
		close(c.closed)
	}
	return c.closeErr
}

func (c *dnsDialFixtureConn) Write(p []byte) (int, error) {
	c.writes++
	return len(p), nil
}

const dnsDialFixtureAddress = "[2001:db8::5]:853"

func TestDialDNSOutboundAdmission(t *testing.T) {
	reserved := &dnsDialFixtureOutbound{tag: "direct", kind: "socks"}
	group := &dnsDialFixtureGroup{dnsDialFixtureOutbound: &dnsDialFixtureOutbound{tag: "waiting", kind: "selector"}}
	namedDirect := &dnsDialFixtureOutbound{tag: "tunnel", kind: "direct"}
	for _, tt := range []struct {
		name, address, reason string
		out                   adapter.Outbound
		running               bool
		safeDial              bool
		wantErr               error
	}{
		{name: "missing wins over reserved and malformed", address: "malformed", out: reserved, reason: "DNS connection route is not running"},
		{name: "nil wins over malformed", address: "malformed", running: true, reason: "DNS: direct in connection chain, use an explicit fallback"},
		{name: "reserved tag wins over malformed", address: "malformed", out: reserved, running: true, safeDial: true, reason: "DNS: direct in connection chain, use an explicit fallback"},
		{name: "unresolved wins over malformed", address: "malformed", out: group, running: true, safeDial: true, reason: "DNS connection route has no tunnel selected"},
		{name: "malformed address", address: "malformed", out: group, running: true, wantErr: &net.AddrError{}},
		{name: "out of range port before named direct", address: "resolver.test:65536", out: namedDirect, running: true, safeDial: true, wantErr: strconv.ErrRange},
		{name: "nonnumeric port", address: "resolver.test:dns", out: namedDirect, running: true, wantErr: strconv.ErrSyntax},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var direct dnsDirectDial
			if tt.safeDial {
				direct = func(context.Context, string, string, string) (net.Conn, error) {
					assert.Fail(t, "named direct dial ran before admission")
					return nil, errors.New("unexpected named direct dial")
				}
			}
			conn, err := dialDNSOutbound(t.Context(), context.Background(), "tcp", tt.address, "route", tt.out, tt.running, direct)
			if conn != nil {
				defer conn.Close()
			}
			require.True(t, conn == nil, "admission returned a connection: %T", conn)
			require.Error(t, err, "admission returned no error")
			var wantAddrErr *net.AddrError
			switch {
			case tt.wantErr == nil:
				assert.EqualError(t, err, tt.reason)
			case errors.As(tt.wantErr, &wantAddrErr):
				var addrErr *net.AddrError
				if assert.ErrorAs(t, err, &addrErr, "error = %v, want malformed host:port error", err) {
					assert.Equal(t, "malformed", addrErr.Addr, "error = %v, want malformed host:port error", err)
				}
			default:
				assert.ErrorIs(t, err, tt.wantErr)
			}
		})
	}
}

func TestDialDNSOutboundRouting(t *testing.T) {
	for _, tt := range []struct {
		name, wantDial          string
		groupKind, unsafeMember string
		direct, named, pending  bool
		wantAttach              bool
	}{
		{name: "native selector", groupKind: "selector", direct: true, wantDial: "group"},
		{name: "unvetted caller dials original selector", groupKind: "selector", wantDial: "group"},
		{name: "unvetted unresolved selector dials normally", groupKind: "selector", pending: true, wantDial: "group"},
		{name: "unvetted named direct dials original", named: true, wantDial: "leaf"},
		{name: "vetted named direct uses supplied dial", named: true, direct: true, wantDial: "named"},
		{name: "vetted standalone proxy", direct: true, wantDial: "leaf"},
		{name: "named direct group member", groupKind: "selector", direct: true, named: true, wantDial: "named", wantAttach: true},
		{name: "non-selector group", groupKind: "urltest", direct: true, wantDial: "leaf", wantAttach: true},
		{name: "selector without manager", groupKind: "selector", unsafeMember: "no-manager", direct: true, wantDial: "leaf", wantAttach: true},
		{name: "selector with missing alternate", groupKind: "selector", unsafeMember: "missing", direct: true, wantDial: "leaf", wantAttach: true},
		{name: "selector with named direct alternate", groupKind: "selector", unsafeMember: "named", direct: true, wantDial: "leaf", wantAttach: true},
		{name: "selector with reserved alternate tag", groupKind: "selector", unsafeMember: "reserved", direct: true, wantDial: "leaf", wantAttach: true},
		{name: "selector with nested alternate", groupKind: "selector", unsafeMember: "nested", direct: true, wantDial: "leaf", wantAttach: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			closeErr := errors.New("fixture close error")
			raw := &dnsDialFixtureConn{closeErr: closeErr}
			var dials []string
			record := func(kind, network, address string) (net.Conn, error) {
				dials = append(dials, kind)
				assert.Equal(t, "udp", network, "%s dial network", kind)
				assert.Equal(t, dnsDialFixtureAddress, address, "%s dial address", kind)
				return raw, nil
			}
			outbound := func(tag, dial string) *dnsDialFixtureOutbound {
				return &dnsDialFixtureOutbound{tag: tag, kind: "socks", dial: func(_ context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
					return record(dial, network, dst.String())
				}}
			}
			leaf := outbound("tunnel", "leaf")
			if tt.named {
				leaf.kind = "direct"
			}
			var direct dnsDirectDial
			if tt.direct {
				direct = func(_ context.Context, network, address, tag string) (net.Conn, error) {
					assert.Equal(t, "tunnel", tag, "named direct tag")
					return record("named", network, address)
				}
			}
			var out adapter.Outbound = leaf
			var attached, detached int
			eng := context.Background()
			if tt.groupKind != "" {
				base := outbound("group", "group")
				base.kind = tt.groupKind
				group := &dnsDialFixtureGroup{dnsDialFixtureOutbound: base, selected: leaf, members: []string{"tunnel", "alternate"}}
				if tt.pending {
					group.selected = nil
				}
				group.attach = func(c io.Closer) func() {
					attached++
					assert.Same(t, raw, c, "group must attach the open dial result")
					assert.Equal(t, int32(0), raw.closes.Load(), "group must attach the open dial result")
					return func() {
						detached++
						assert.Equal(t, int32(1), raw.closes.Load(), "group must detach after the socket is closed")
					}
				}
				out = group
				alternate := outbound("alternate", "alternate")
				members := map[string]adapter.Outbound{"tunnel": leaf, "alternate": alternate}
				switch tt.unsafeMember {
				case "missing":
					delete(members, "alternate")
				case "named":
					alternate.kind = "direct"
				case "reserved":
					alternate.tag = "direct"
				case "nested":
					members["alternate"] = &dnsDialFixtureGroup{dnsDialFixtureOutbound: alternate}
				}
				if tt.unsafeMember != "no-manager" {
					eng = service.ContextWith[adapter.OutboundManager](eng, dnsDialFixtureManager{members: members})
				}
			}
			conn, err := dialDNSOutbound(t.Context(), eng, "udp", dnsDialFixtureAddress, "route", out, true, direct)
			if err != nil && conn != nil {
				defer conn.Close()
			}
			require.NoError(t, err, "dial returned error")
			require.NotNil(t, conn, "dial returned nil connection")
			assert.Equal(t, []string{tt.wantDial}, dials, "dialed targets")
			wantAttach := 0
			if tt.wantAttach {
				wantAttach = 1
			}
			assert.Equal(t, wantAttach, attached, "before close attached")
			assert.Equal(t, 0, detached, "before close detached")
			assert.Equal(t, int32(0), raw.closes.Load(), "before close closes")
			assert.ErrorIs(t, conn.Close(), closeErr, "close error")
			_ = conn.Close()
			assert.Equal(t, wantAttach, detached, "after two closes detached")
			assert.Equal(t, int32(2), raw.closes.Load(), "after two closes closes")
		})
	}
}

func TestDialDNSOutboundReselection(t *testing.T) {
	for _, tt := range []struct {
		name                 string
		native, legacy, fail bool
		detach               bool
	}{
		{name: "native switch closes result", native: true},
		{name: "guarded switch after attach closes and detaches", detach: true},
		{name: "guarded switch tolerates no detach"},
		{name: "original dial mode accepts switch", legacy: true},
		{name: "dial error wins over switch", fail: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := &dnsDialFixtureConn{closeErr: errors.New("fixture cleanup error")}
			dialErr := errors.New("original dial failed")
			leaf := &dnsDialFixtureOutbound{tag: "first", kind: "socks"}
			// Different outbound instance with the same tag: equal tags do not establish ownership.
			replacement := &dnsDialFixtureOutbound{tag: "first", kind: "socks"}
			group := &dnsDialFixtureGroup{
				dnsDialFixtureOutbound: &dnsDialFixtureOutbound{tag: "route", kind: "selector"},
				selected:               leaf,
				members:                []string{"first"},
			}
			var captured context.Context
			dial := func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
				captured = ctx
				if tt.native || tt.legacy || tt.fail {
					group.selected = replacement
				}
				if tt.fail {
					return nil, dialErr
				}
				return raw, nil
			}
			group.dial, leaf.dial = dial, dial
			var attached, detached int
			group.attach = func(c io.Closer) func() {
				attached++
				group.selected = replacement
				assert.Same(t, raw, c, "attached result was not the open dial result")
				assert.Equal(t, int32(0), raw.closes.Load(), "attached result was not the open dial result")
				if !tt.detach {
					return nil
				}
				return func() {
					detached++
					assert.Equal(t, int32(1), raw.closes.Load(), "rejected connection detached before close")
				}
			}
			eng := context.Background()
			if tt.native {
				eng = service.ContextWith[adapter.OutboundManager](eng, dnsDialFixtureManager{members: map[string]adapter.Outbound{"first": leaf}})
			}
			var direct dnsDirectDial
			if !tt.legacy {
				direct = func(context.Context, string, string, string) (net.Conn, error) {
					return nil, errors.New("unexpected direct dial")
				}
			}
			conn, err := dialDNSOutbound(t.Context(), eng, "tcp", "resolver.test:0", "route", group, true, direct)
			defer func() {
				if conn != nil {
					_ = conn.Close()
				}
			}()
			switch {
			case tt.legacy:
				require.NoError(t, err, "original group dial")
				require.NotNil(t, conn, "original group dial")
				require.Equal(t, 0, attached, "original group dial attaches")
				require.Equal(t, int32(0), raw.closes.Load(), "original group dial closes")
				_ = conn.Close()
				conn = nil
			case tt.fail:
				assert.True(t, conn == nil, "failed dial conn: %T", conn)
				assert.ErrorIs(t, err, dialErr, "failed dial err")
				assert.Equal(t, int32(0), raw.closes.Load(), "failed dial closes")
				assert.Equal(t, 0, attached, "failed dial attaches")
			default:
				wantAttach, wantDetach := 0, 0
				if !tt.native {
					wantAttach = 1
				}
				if tt.detach {
					wantDetach = 1
				}
				assert.True(t, conn == nil, "reselection conn: %T", conn)
				assert.EqualError(t, err, "DNS connection route changed during dial", "reselection err")
				assert.Equal(t, wantAttach, attached, "reselection attaches")
				assert.Equal(t, wantDetach, detached, "reselection detaches")
				assert.Equal(t, int32(1), raw.closes.Load(), "reselection closes")
			}
			if assert.NotNil(t, captured, "completion did not cancel the dial context") {
				assert.Same(t, context.Canceled, captured.Err(), "completion did not cancel the dial context")
			}
			assert.NoError(t, eng.Err(), "completion canceled the engine")
			assert.NoError(t, t.Context().Err(), "completion canceled the caller")
		})
	}
}

func TestDialDNSOutboundCancellation(t *testing.T) {
	type key struct{}
	for _, name := range []string{"query deadline first", "engine deadline first", "query cancellation", "engine cancellation", "close releases the dial"} {
		t.Run(name, func(t *testing.T) {
			queryBase := context.WithValue(t.Context(), key{}, "query")
			engineBase := context.WithValue(context.Background(), key{}, "engine")
			query, cancelQuery := context.WithCancel(queryBase)
			eng, cancelEngine := context.WithCancel(engineBase)
			t.Cleanup(cancelQuery)
			t.Cleanup(cancelEngine)
			now := time.Now()
			var wantDeadline time.Time
			switch name {
			case "query deadline first", "engine deadline first":
				queryDeadline, engineDeadline := now.Add(time.Hour), now.Add(2*time.Hour)
				if name == "engine deadline first" {
					queryDeadline, engineDeadline = engineDeadline, queryDeadline
				}
				wantDeadline = now.Add(time.Hour)
				var stopQueryDeadline, stopEngineDeadline context.CancelFunc
				query, stopQueryDeadline = context.WithDeadline(query, queryDeadline)
				eng, stopEngineDeadline = context.WithDeadline(eng, engineDeadline)
				t.Cleanup(stopQueryDeadline)
				t.Cleanup(stopEngineDeadline)
			}
			raw := &dnsDialFixtureConn{closed: make(chan struct{})}
			var captured context.Context
			out := &dnsDialFixtureOutbound{tag: "proxy", kind: "socks", dial: func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
				captured = ctx
				return raw, nil
			}}
			conn, err := dialDNSOutbound(query, eng, "tcp", "resolver.test:443", "route", out, true, nil)
			if (conn == nil || err != nil || captured == nil) && conn != nil {
				defer conn.Close()
			}
			require.NoError(t, err, "dial returned error")
			require.NotNil(t, conn, "dial returned nil connection")
			require.NotNil(t, captured, "dial did not capture context")
			assert.Equal(t, "engine", captured.Value(key{}), "dial context value")
			got, ok := captured.Deadline()
			assert.Equal(t, !wantDeadline.IsZero(), ok, "dial deadline ok")
			assert.True(t, got.Equal(wantDeadline), "dial deadline = %v, want %v", got, wantDeadline)
			switch name {
			case "query cancellation":
				cancelQuery()
			case "engine cancellation":
				cancelEngine()
			default:
				_ = conn.Close()
			}
			select {
			case <-captured.Done():
				assert.Same(t, context.Canceled, captured.Err(), "dial context error")
			case <-time.After(time.Second):
				assert.Fail(t, "dial context stayed active")
			}
			switch name {
			case "query cancellation":
				n, err := conn.Write([]byte("query"))
				assert.Equal(t, 5, n, "query cancellation write bytes")
				assert.NoError(t, err, "query cancellation write error")
				assert.Equal(t, 1, raw.writes, "query cancellation writes")
				assert.Equal(t, int32(0), raw.closes.Load(), "query cancellation closes")
				_ = conn.Close()
			case "engine cancellation":
				select {
				case <-raw.closed:
				case <-time.After(time.Second):
					assert.Fail(t, "retiring the generation did not close the socket")
				}
				n, err := conn.Write([]byte("query"))
				assert.Equal(t, 0, n, "retired generation allowed a write")
				assert.ErrorIs(t, err, context.Canceled, "retired generation write error")
				assert.Equal(t, 0, raw.writes, "retired generation writes")
				_ = conn.Close()
			default:
				assert.NoError(t, query.Err(), "close query error")
				assert.NoError(t, eng.Err(), "close engine error")
				assert.Equal(t, int32(1), raw.closes.Load(), "close socket closes")
			}
		})
	}
}

func TestDNSDestinationsApproval(t *testing.T) {
	const (
		local     = "192.0.2.10"
		other     = "192.0.2.11"
		public    = "udp://8.8.8.8"
		resolver  = "https://resolver.example"
		malformed = "%"
	)
	config := func(dns model.DNS) *model.Config { return &model.Config{DNS: dns} }
	direct := func(upstreams ...string) *model.Config {
		return config(model.DNS{Route: "direct", Upstreams: upstreams})
	}
	pinned := func(pin, unused string, upstreams ...string) *model.Config {
		next := direct(upstreams...)
		next.DNS.Bootstrap = map[string]string{"resolver.example": pin, "unused.example": unused}
		return next
	}
	tunnel := func(id, failure string, upstreams ...string) *model.Config {
		next := config(model.DNS{Route: "connection", Connection: id, Failure: failure, Upstreams: upstreams})
		next.Connections = []model.Connection{{ID: "primary"}, {ID: "backup"}}
		return next
	}
	changedProfile := tunnel("primary", "strict")
	changedProfile.Connections[0].Disabled = true
	fallback := func(route, endpoint, pin string) *model.Config {
		return config(model.DNS{Route: route, Fallback: endpoint, Bootstrap: map[string]string{"resolver.example": pin}})
	}
	udpFallback := func(endpoint, pin string) *model.Config {
		return config(model.DNS{Route: "direct", UDPFallback: endpoint, Bootstrap: map[string]string{"2001:db8::1": pin}})
	}
	for _, tc := range []struct {
		name         string
		before, next *model.Config
		want         error
	}{
		{"nil current and nil upstreams", nil, direct(), nil},
		{"nil current and empty upstreams", nil, config(model.DNS{Upstreams: []string{}}), nil},
		{"nil current allows a public upstream", nil, direct(public), nil},
		{"nil current denies an unapproved private upstream", nil, direct(local), ErrPanelAccess},
		{"new hostname without a pin is not automatically public", nil, direct(resolver), ErrPanelAccess},
		{"new hostname with a public pin is allowed", nil, pinned("8.8.8.8", "", resolver), nil},
		{"keep an applied hostname without a pin", direct(resolver), direct(resolver), nil},
		{"private identity uses its parsed transport and port", direct(local), direct("udp://" + local + ":53"), nil},
		{"a new private port requires approval", direct(local), direct("udp://" + local + ":54"), ErrPanelAccess},
		{"a new private transport requires approval", direct(local), direct("tls://" + local), ErrPanelAccess},
		{"a new DoH path on the same private address requires approval", pinned(local, "", resolver), pinned(local, "", resolver+"/other"), ErrPanelAccess},
		{"a new TLS hostname on the same private address requires approval", pinned(local, "", resolver),
			config(model.DNS{Upstreams: []string{"https://other.example"}, Bootstrap: map[string]string{"other.example": local}}), ErrPanelAccess},
		{"changing an effective private pin requires approval", pinned(local, "", resolver), pinned(other, "", resolver), ErrPanelAccess},
		{"changing an unused pin is allowed", pinned(local, local, resolver), pinned(local, other, resolver), nil},
		{"a pin can make a numeric public host private", direct(public),
			config(model.DNS{Upstreams: []string{public}, Bootstrap: map[string]string{"8.8.8.8": local}}), ErrPanelAccess},
		{"reorder, add and remove duplicate approved upstreams", direct(local, public, local, other), direct(other, other, local, public), nil},
		{"reordering does not hide an unapproved upstream", direct(local, public), direct(public, local, other), ErrPanelAccess},
		{"remove applied upstreams", direct(local), direct(), nil},
		{"skip malformed applied upstream and retain a later valid one", direct(malformed, local), direct(local), nil},
		{"reject malformed proposed upstream even if applied", direct(malformed, local), direct(local, malformed), ErrPanelAccess},
		{"nil current cannot supply an applied tunnel", nil, tunnel("primary", "strict"), ErrPanelAccess},
		{"cannot switch from direct to an unapplied DNS tunnel", direct(public), tunnel("primary", "strict", public), ErrPanelAccess},
		{"same tunnel allows retained upstream", tunnel("primary", "strict", local), tunnel("primary", "strict", local), nil},
		{"same tunnel allows order and multiplicity changes", tunnel("primary", "strict", local, public), tunnel("primary", "strict", public, local, local), nil},
		{"same tunnel denies a new public upstream", tunnel("primary", "strict", local), tunnel("primary", "strict", local, public), ErrPanelAccess},
		{"selecting a different applied tunnel requires approval", tunnel("primary", "strict"), tunnel("backup", "strict"), ErrPanelAccess},
		{"enabling direct failure requires approval", tunnel("primary", "strict"), tunnel("primary", "direct"), ErrPanelAccess},
		{"disabling direct failure also requires approval", tunnel("primary", "direct"), tunnel("primary", "strict"), ErrPanelAccess},
		{"retaining direct failure is allowed", tunnel("primary", "direct", local), tunnel("primary", "direct", local), nil},
		{"non-direct failure spellings are equivalent", tunnel("primary", ""), tunnel("primary", "strict"), nil},
		{"changed running tunnel profile requires approval", tunnel("primary", "strict"), changedProfile, ErrPanelAccess},
		{"leaving a tunnel allows a public resolver", tunnel("primary", "strict", local), direct(public), nil},
		{"leaving a tunnel does not grant its private resolver", tunnel("primary", "strict", local), direct(local), ErrPanelAccess},
		{"removing a legacy fallback is allowed", fallback("", "resolver.example:53", local), direct(), nil},
		{"a new legacy fallback is denied even if public", nil, fallback("", "8.8.8.8:53", ""), ErrPanelAccess},
		{"same legacy fallback allows equivalent port spelling", fallback("", "resolver.example:53", local), fallback("", "resolver.example:053", local), nil},
		{"changing legacy fallback pin requires approval", fallback("", "resolver.example:53", local), fallback("", "resolver.example:53", other), ErrPanelAccess},
		{"explicit route ignores an invalid legacy fallback", nil, fallback("direct", malformed, ""), nil},
		{"explicit route cannot grant the same fallback in legacy mode", fallback("direct", "resolver.example:53", local), fallback("", "resolver.example:53", local), ErrPanelAccess},
		{"invalid applied legacy fallback grants nothing", fallback("", malformed, ""), fallback("", "resolver.example:53", local), ErrPanelAccess},
		{"invalid proposed legacy fallback is denied", fallback("", "resolver.example:53", local), fallback("", malformed, ""), ErrPanelAccess},
		{"removing UDP fallback is allowed", udpFallback("[2001:db8::1]:53", local), direct(), nil},
		{"a new UDP fallback is denied even if public", nil, udpFallback("8.8.8.8:53", ""), ErrPanelAccess},
		{"same UDP fallback ignores bootstrap and IPv6 spelling", udpFallback("[2001:db8::1]:53", local), udpFallback("[2001:0db8:0::1]:53", other), nil},
		{"changing UDP fallback port requires approval", udpFallback("[2001:db8::1]:53", local), udpFallback("[2001:db8::1]:54", local), ErrPanelAccess},
		{"invalid applied UDP fallback grants nothing", udpFallback(malformed, ""), udpFallback("[2001:db8::1]:53", local), ErrPanelAccess},
		{"invalid proposed UDP fallback is denied", udpFallback("[2001:db8::1]:53", local), udpFallback(malformed, ""), ErrPanelAccess},
		{"equal invalid UDP fallbacks are denied", udpFallback(malformed, ""), udpFallback(malformed, ""), ErrPanelAccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := CheckDNSProbeAccess(RestrictPanelAccess(t.Context()), tc.before, tc.next)
			if tc.want == nil {
				require.NoError(t, got, "restricted DNS probe approval")
			} else {
				require.Equal(t, tc.want, got, "restricted DNS probe approval")
			}
		})
	}
}

func TestDNSListenerConfigProjectsOrdinaryLANs(t *testing.T) {
	d := &Daemon{cfg: &model.Config{LAN: model.LAN{Interface: "br-lan"}}}

	single := d.dnsListenerConfig()
	assert.False(t, single.IPv4Only, "single LAN IPv4Only")
	assert.Empty(t, single.BindInterface, "single LAN bind interface")

	d.cfg.LAN.AdditionalInterfaces = []string{"br-guest"}
	multiple := d.dnsListenerConfig()
	assert.True(t, multiple.IPv4Only, "multiple LANs IPv4Only")
	assert.Empty(t, multiple.BindInterface, "multiple LANs bind interface")
}

func scopedDNSStartFixture(upstream string) *Daemon {
	// Bypass OpenWrt device binding, which requires Linux capabilities. The
	// local test core stands in for the selected outbound, never a real tunnel.
	return &Daemon{cfg: &model.Config{
		OpenWrtScope: &model.OpenWrtScope{
			Group: "work", DNSListen: "127.0.0.1:0", DNSUpstream: upstream,
		},
		Groups: []model.Group{{Name: "work", Target: "scoped-peer", Entries: []string{"work.test"}}},
	}}
}

func startScopedDNSLoopbackCore(t *testing.T, d *Daemon) {
	t.Helper()
	_, err := d.eng.Apply([]byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"scoped-peer"}]}`))
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.eng.Close() })
}

func startScopedDNSUDPFixture(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	ready := make(chan struct{})
	s := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { close(ready) }}
	done := make(chan error, 1)
	go func() { done <- s.ActivateAndServe() }()
	select {
	case <-ready:
		t.Cleanup(func() { _ = s.Shutdown() })
	case err := <-done:
		require.FailNowf(t, "start loopback DNS upstream", "%v", err)
	}
	return pc.LocalAddr().String()
}

func scopedDNSExchange(t *testing.T, addr, transport, name string, qtype uint16, rcode int) *dns.Msg {
	t.Helper()
	q := new(dns.Msg).SetQuestion(name, qtype)
	r, _, err := (&dns.Client{Net: transport, Timeout: 2 * time.Second}).ExchangeContext(t.Context(), q, addr)
	require.NoError(t, err, "%s %s", transport, name)
	require.Equal(t, rcode, r.Rcode, "%s %s: want %s, got %v", transport, name, dns.RcodeToString[rcode], r)
	return r
}

func TestScopedDNSStartRoutesAndPreservesOrdinaryPolicy(t *testing.T) {
	upstream := func(ip string) string {
		return startScopedDNSUDPFixture(t, func(w dns.ResponseWriter, q *dns.Msg) {
			r := new(dns.Msg).SetReply(q)
			name := q.Question[0].Name
			record := name + " 300 IN A " + ip
			if q.Question[0].Qtype == dns.TypeHTTPS {
				record = name + " 300 IN HTTPS 1 . alpn=h2 ech=AAE= ipv4hint=" + ip
			}
			rr, err := dns.NewRR(record)
			if !assert.NoError(t, err) {
				return
			}
			r.Answer = []dns.RR{rr}
			_ = w.WriteMsg(r)
		})
	}
	d := scopedDNSStartFixture("udp://" + upstream("192.0.2.21"))
	startScopedDNSLoopbackCore(t, d)
	ordinaryAddr := netip.MustParseAddrPort(upstream("192.0.2.11"))
	var observationsMu sync.Mutex
	var observed []string
	cfg := dnsfront.Config{
		Admission: &d.dnsAdmission,
		Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: "127.0.0.1", Port: ordinaryAddr.Port()}},
		Blocked:   func(name string) bool { return name == "blocked.work.test." },
		StripECH:  func(name string) bool { return name == "routed.test." },
		Observe: func(name string, _ *dns.Msg, _ time.Time) dnsfront.AnswerRoute {
			observationsMu.Lock()
			defer observationsMu.Unlock()
			observed = append(observed, name)
			return dnsfront.AnswerRoute{}
		},
	}
	require.NoError(t, d.startScopedDNS(cfg))
	t.Cleanup(d.closeScopedDNSLocked)
	addr := d.dnsScoped.Addr()
	const scopedName = "api.work.test."
	r := scopedDNSExchange(t, addr, "udp", scopedName, dns.TypeA, dns.RcodeServerFailure)
	require.Empty(t, r.Answer, "suspended admission returned answers")
	d.dnsAdmission.Resume()
	for _, transport := range []string{"udp", "tcp"} {
		for _, tc := range []struct{ name, ip string }{
			{scopedName, "192.0.2.21"},
			{"notwork.test.", "192.0.2.11"},
			{"blocked.work.test.", "0.0.0.0"},
		} {
			r := scopedDNSExchange(t, addr, transport, tc.name, dns.TypeA, dns.RcodeSuccess)
			require.Len(t, r.Answer, 1, "%s %s: want one A record", transport, tc.name)
			a, ok := r.Answer[0].(*dns.A)
			require.True(t, ok, "%s %s: want A %s, got %v", transport, tc.name, tc.ip, r.Answer[0])
			require.Equal(t, tc.ip, a.A.String(), "%s %s", transport, tc.name)
		}
	}
	observationsMu.Lock()
	got := slices.Clone(observed)
	observationsMu.Unlock()
	assert.Equal(t, []string{"notwork.test.", "notwork.test."}, got, "ordinary observer")
	for _, tc := range []struct {
		name    string
		wantECH bool
	}{
		{scopedName, false},
		{"routed.test.", false},
		{"notwork.test.", true},
	} {
		r := scopedDNSExchange(t, addr, "tcp", tc.name, dns.TypeHTTPS, dns.RcodeSuccess)
		require.Len(t, r.Answer, 1, "%s: want one HTTPS record", tc.name)
		https, ok := r.Answer[0].(*dns.HTTPS)
		require.True(t, ok, "%s: want HTTPS, got %v", tc.name, r.Answer[0])
		hasECH := slices.ContainsFunc(https.Value, func(p dns.SVCBKeyValue) bool { return p.Key() == dns.SVCB_ECHCONFIG })
		hasALPN := slices.ContainsFunc(https.Value, func(p dns.SVCBKeyValue) bool { return p.Key() == dns.SVCB_ALPN })
		assert.Equal(t, tc.wantECH, hasECH, "%s: ECH presence in %v", tc.name, https.Value)
		assert.True(t, hasALPN, "%s: ALPN should be retained in %v", tc.name, https.Value)
	}
}

func TestScopedDNSStartBindConflictAndRecovery(t *testing.T) {
	cfg := dnsfront.Config{DropAAAA: true}
	t.Run("no scope", func(t *testing.T) {
		d := &Daemon{cfg: &model.Config{}}
		require.NoError(t, d.startScopedDNS(cfg))
		require.Nil(t, d.dnsScoped, "unconfigured scope started DNS")
		require.Nil(t, d.dnsScopeResolver, "unconfigured scope started DNS resolver")
	})
	t.Run("TCP conflict releases UDP and allows retry", func(t *testing.T) {
		packet, stream := listenDNSPair(t)
		defer stream.Close()
		require.NoError(t, packet.Close())
		addr := stream.Addr().String()
		d := scopedDNSStartFixture("udp://127.0.0.1:1")
		d.cfg.OpenWrtScope.DNSListen = addr
		err := d.startScopedDNS(cfg)
		var op *net.OpError
		require.ErrorIs(t, err, errScopedDNSListener, "expected a classified TCP bind conflict")
		require.True(t, isScopedBindConflict(err, d.cfg.OpenWrtScope), "expected a classified TCP bind conflict, got %v", err)
		require.ErrorAs(t, err, &op)
		require.Equal(t, "tcp4", op.Net)
		require.Nil(t, d.dnsScoped, "failed start published a partial DNS scope")
		require.Nil(t, d.dnsScopeResolver, "failed start published a partial DNS scope")
		check, err := net.ListenPacket("udp4", addr)
		require.NoError(t, err, "TCP bind failure left UDP occupied")
		_ = check.Close()
		_ = stream.Close()
		require.NoError(t, d.startScopedDNS(cfg), "retry after port was released")
		t.Cleanup(d.closeScopedDNSLocked)
		for _, transport := range []string{"udp", "tcp"} {
			r := scopedDNSExchange(t, addr, transport, "work.test.", dns.TypeAAAA, dns.RcodeSuccess)
			assert.Empty(t, r.Answer, "%s: expected AAAA suppression after retry", transport)
		}
	})
}

func TestScopedDNSStartPreventsFallbackToOrdinaryListener(t *testing.T) {
	// A non-TLS loopback service fails the direct encrypted retry promptly.
	nonTLS := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(nonTLS.Close)
	encrypted, err := model.ParseUpstream("tls://" + strings.TrimPrefix(nonTLS.URL, "http://"))
	require.NoError(t, err)
	for _, path := range []string{"cold open", "already bound"} {
		t.Run(path, func(t *testing.T) {
			ordinary := dnsfront.New(dnsfront.Config{
				Listen: "127.0.0.1:0", Blocked: func(string) bool { return true },
			})
			require.NoError(t, ordinary.Start())
			t.Cleanup(func() { _ = ordinary.Close() })
			d := scopedDNSStartFixture("udp://127.0.0.1:1")
			var plaintextAttempts atomic.Int32
			cfg := dnsfront.Config{
				Listen: ordinary.Addr(), Route: "connection:test", DirectFallback: true,
				Upstreams:     []model.Upstream{encrypted},
				UDPFallback:   netip.MustParseAddrPort(ordinary.Addr()),
				DialContext:   func(context.Context, string, string) (net.Conn, error) { return nil, syscall.ECONNREFUSED },
				OnUDPFallback: func() { plaintextAttempts.Add(1) },
				Observe:       func(string, *dns.Msg, time.Time) dnsfront.AnswerRoute { return dnsfront.AnswerRoute{} },
			}
			if path == "already bound" {
				d.dns = ordinary
				cfg.Listen = "127.0.0.1:0"
			}
			require.NoError(t, d.startScopedDNS(cfg))
			t.Cleanup(d.closeScopedDNSLocked)
			r := scopedDNSExchange(t, d.dnsScoped.Addr(), "udp", "outside.test.", dns.TypeA, dns.RcodeServerFailure)
			require.Empty(t, r.Answer, "scoped frontend sent plaintext DNS back to the ordinary frontend")
			require.Zero(t, plaintextAttempts.Load(), "scoped frontend sent plaintext DNS back to the ordinary frontend")
		})
	}
}

func TestScopedDNSStartCloseCancelsPendingQuery(t *testing.T) {
	entered := make(chan struct{}, 1)
	upstream := startScopedDNSUDPFixture(t, func(_ dns.ResponseWriter, _ *dns.Msg) {
		select {
		case entered <- struct{}{}:
		default:
		}
		// Leave the upstream request unanswered until the inlet is retired.
	})
	d := scopedDNSStartFixture("udp://" + upstream)
	startScopedDNSLoopbackCore(t, d)
	cfg := dnsfront.Config{Listen: "127.0.0.1:0", Admission: &d.dnsAdmission, DropAAAA: true}
	d.dnsAdmission.Resume()
	d.dns = dnsfront.New(cfg)
	require.NoError(t, d.dns.Start())
	ordinaryAddr := d.dns.Addr()
	t.Cleanup(d.closeDNSLocked)
	require.NoError(t, d.startScopedDNS(cfg))
	addr := d.dnsScoped.Addr()
	result := make(chan *dns.Msg, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// The wire client's UDP read can expire in 2s despite the 5s scoped
	// resolver timeout. Start the budget before the query so time already
	// spent reaching the upstream cannot make expiry look like cancellation.
	const cancelBudget = time.Second
	queryStarted := time.Now()
	go func() {
		reply, _, _ := (&dns.Client{Net: "tcp", Timeout: 8 * time.Second}).ExchangeContext(ctx,
			new(dns.Msg).SetQuestion("api.work.test.", dns.TypeA), addr)
		result <- reply
	}()
	select {
	case <-entered:
	case <-time.After(cancelBudget):
		require.FailNow(t, "scoped query did not reach the selected upstream")
	}
	shutdownStarted := time.Now()
	require.Less(t, shutdownStarted.Sub(queryStarted), cancelBudget, "scoped query reached the upstream too late to test cancellation")
	d.closeScopedDNSLocked()
	assert.Less(t, time.Since(queryStarted), cancelBudget,
		"scoped shutdown did not cancel the pending query within %s of query start (%s before shutdown)",
		cancelBudget, shutdownStarted.Sub(queryStarted))
	select {
	case r := <-result:
		// Retirement can close the stream or report SERVFAIL before closing it.
		if r != nil {
			assert.Equal(t, dns.RcodeServerFailure, r.Rcode, "retired scoped stream returned unexpected rcode: %v", r)
			assert.Empty(t, r.Answer, "retired scoped stream returned answers: %v", r)
		}
	case <-time.After(2 * time.Second):
		assert.Fail(t, "retired scoped stream remained open")
	}
	d.cfg.OpenWrtScope.DNSListen = addr
	require.NoError(t, d.startScopedDNS(cfg), "reopen scoped listener")
	for _, transport := range []string{"udp", "tcp"} {
		for _, listen := range []string{ordinaryAddr, addr} {
			r := scopedDNSExchange(t, listen, transport, "work.test.", dns.TypeAAAA, dns.RcodeSuccess)
			assert.Empty(t, r.Answer, "%s at %s: want empty AAAA response", transport, listen)
		}
	}
}
