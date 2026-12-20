package daemon

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
