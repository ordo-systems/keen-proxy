package daemon

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

func dnsTestConnectProxy(t *testing.T, upstream net.Addr, connects *atomic.Int32) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
		if r.Method != http.MethodConnect || r.RequestURI != want {
			t.Errorf("proxy request = %s %s, want CONNECT %s", r.Method, r.RequestURI, want)
		} else {
			connects.Add(1)
		}
		http.Error(w, "fixture refuses CONNECT", http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)
	addr := proxy.Listener.Addr().(*net.TCPAddr)
	if !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("proxy fixture must bind IPv4 loopback")
	}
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
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: cfg, log: slog.Default()}
	d.live.Store(cfg)
	if _, err := d.eng.Apply(raw); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.eng.Close() })
	generation := d.eng.Generation()
	if _, _, ok := d.eng.OutboundAt("vpn", generation); !ok {
		t.Fatal("fixture tunnel is not present in the running engine")
	}

	probe := func(t *testing.T, wantHits int32) {
		t.Helper()
		beforeAccepts, beforeConnects := accepts.Load(), connects.Load()
		got, err := d.CheckDNS(t.Context(), cfg.Clone())
		gotAccepts, gotConnects := accepts.Load()-beforeAccepts, connects.Load()-beforeConnects
		t.Logf("rcode=%s, proxy accepts=%d, CONNECT requests=%d", dns.RcodeToString[got.RCode], gotAccepts, gotConnects)
		if err != nil || got.RCode != dns.RcodeServerFailure || got.Error != "SERVFAIL" || got.Route != "" ||
			gotAccepts != wantHits || gotConnects != wantHits || d.eng.Generation() != generation {
			t.Fatalf("check = %+v, %v; accepts=%d CONNECTs=%d, want SERVFAIL with no route and %d hits on each counter in the same generation",
				got, err, gotAccepts, gotConnects, wantHits)
		}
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
		if (r.ProtoMajor == 2) != http2 {
			t.Errorf("unexpected DoH protocol %s", r.Proto)
		}
		raw, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(raw) != nil {
			t.Error("bad DNS")
		}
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
	if _, err := d.eng.Apply(raw); err != nil {
		t.Fatal(err)
	}
	defer d.eng.Close()
	c := d.dnsConfig(cfg.DNS, cfg)
	c.TLSRoots = x509.NewCertPool()
	c.TLSRoots.AddCert(upstream.Certificate())
	resolver := dnsfront.New(c)
	defer resolver.CloseIdle()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	if r, _ := resolver.ResolveRaw(context.Background(), q); r.Rcode != 0 || connects.Load() != 1 {
		t.Fatal(r, connects.Load())
	}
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
	if err := subResolver.Start(); err != nil {
		t.Fatal(err)
	}
	d.dnsAdmission.Resume()
	queryLive := func(name string) {
		t.Helper()
		query := new(dns.Msg).SetQuestion(name, dns.TypeA)
		resp, _, err := (&dns.Client{Timeout: 2 * time.Second}).ExchangeContext(t.Context(), query, subResolver.Addr())
		if err != nil || resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("live DNS query %s: %v, %v", name, resp, err)
		}
	}
	queryLive("selector-first.example.")
	queryLive("selector-warm.example.")
	if connects.Load() != 2 || secondConnects.Load() != 0 {
		t.Fatalf("expected a warm pool on the original subscription member, got CONNECT counts %d/%d", connects.Load(), secondConnects.Load())
	}
	if !d.eng.Select(compile.SubscriptionTagPrefix+"feed", "vpn-2") {
		t.Fatal("could not select the second subscription member")
	}
	queryLive("selector-switched.example.")
	if connects.Load() != 2 || secondConnects.Load() != 1 {
		t.Fatalf("live DNS did not follow subscription reselection: CONNECT counts %d/%d", connects.Load(), secondConnects.Load())
	}
	// With the pool warm, replacing the engine must not reuse the previous
	// TLS socket or send the new query through an unchecked named direct.
	pooled := new(dns.Msg).SetQuestion("warm.example.", dns.TypeA)
	if r, _ := resolver.ResolveRaw(t.Context(), pooled); r.Rcode != dns.RcodeSuccess || connects.Load() != 2 {
		t.Fatalf("the DoH pool did not reuse the original proxy connection: %v, proxy connects=%d", r, connects.Load())
	}
	staleQuery := d.snapshotDNSQuery(t.Context())
	priorQueries := upstreamQueries.Load()
	if _, err := d.eng.Apply([]byte(`{"outbounds":[{"type":"direct","tag":"vpn"}]}`)); err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{staleQuery, t.Context()} {
		fresh := new(dns.Msg).SetQuestion("new-generation.example.", dns.TypeA)
		if r, _ := resolver.ResolveRaw(ctx, fresh); r.Rcode != dns.RcodeServerFailure || upstreamQueries.Load() != priorQueries {
			t.Fatalf("retired or unchecked outbound carried a new DoH query: %v", r)
		}
	}
	if _, err := d.eng.Apply(raw); err != nil {
		t.Fatal(err)
	}
	// With the same bootstrap destination reachable directly, a dead proxy still
	// must cause strict failure, proving it cannot silently dial the destination.
	ln.Close()
	resolver.CloseIdle()
	resolver = dnsfront.New(c)
	defer resolver.CloseIdle()
	if r, _ := resolver.ResolveRaw(context.Background(), q); r.Rcode != dns.RcodeServerFailure {
		t.Fatal("strict bypassed dead outbound")
	}
	// Disabling the configured profile leaves strict DNS blocked even though the
	// trusted upstream remains directly reachable.
	cfg.Connections[0].Disabled = true
	out, err := compile.Compile(compile.Input{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	var compiled map[string]json.RawMessage
	if err := json.Unmarshal(out.SingBox, &compiled); err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(map[string]json.RawMessage{"outbounds": compiled["outbounds"]})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.eng.Apply(raw); err != nil {
		t.Fatal(err)
	}
	resolver.CloseIdle()
	c = d.dnsConfig(cfg.DNS, cfg)
	c.TLSRoots = x509.NewCertPool()
	c.TLSRoots.AddCert(upstream.Certificate())
	resolver = dnsfront.New(c)
	defer resolver.CloseIdle()
	if r, _ := resolver.ResolveRaw(context.Background(), q); r.Rcode != dns.RcodeServerFailure || connects.Load() != 2 {
		t.Fatal("strict bypassed disabled outbound", r, connects.Load())
	}
}
