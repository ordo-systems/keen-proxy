package daemon

import (
	"context"
	"errors"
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
	if _, err := d.eng.Apply([]byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"scoped-peer"}]}`)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.eng.Close() })
}

func startScopedDNSUDPFixture(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	ready := make(chan struct{})
	s := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { close(ready) }}
	done := make(chan error, 1)
	go func() { done <- s.ActivateAndServe() }()
	select {
	case <-ready:
		t.Cleanup(func() { _ = s.Shutdown() })
	case err := <-done:
		t.Fatalf("start loopback DNS upstream: %v", err)
	}
	return pc.LocalAddr().String()
}

func scopedDNSExchange(t *testing.T, addr, transport, name string, qtype uint16, rcode int) *dns.Msg {
	t.Helper()
	q := new(dns.Msg).SetQuestion(name, qtype)
	r, _, err := (&dns.Client{Net: transport, Timeout: 2 * time.Second}).ExchangeContext(t.Context(), q, addr)
	if err != nil || r.Rcode != rcode {
		t.Fatalf("%s %s: want %s, got %v (%v)", transport, name, dns.RcodeToString[rcode], r, err)
	}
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
			if err != nil {
				t.Error(err)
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
	if err := d.startScopedDNS(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.closeScopedDNSLocked)
	addr := d.dnsScoped.Addr()
	const scopedName = "api.work.test."
	r := scopedDNSExchange(t, addr, "udp", scopedName, dns.TypeA, dns.RcodeServerFailure)
	if len(r.Answer) != 0 {
		t.Fatalf("suspended admission returned answers: %v", r)
	}
	d.dnsAdmission.Resume()
	for _, transport := range []string{"udp", "tcp"} {
		for _, tc := range []struct{ name, ip string }{
			{scopedName, "192.0.2.21"},
			{"notwork.test.", "192.0.2.11"},
			{"blocked.work.test.", "0.0.0.0"},
		} {
			r := scopedDNSExchange(t, addr, transport, tc.name, dns.TypeA, dns.RcodeSuccess)
			if len(r.Answer) != 1 {
				t.Fatalf("%s %s: want one A record, got %v", transport, tc.name, r.Answer)
			}
			if a, ok := r.Answer[0].(*dns.A); !ok || a.A.String() != tc.ip {
				t.Fatalf("%s %s: want A %s, got %v", transport, tc.name, tc.ip, r.Answer[0])
			}
		}
	}
	observationsMu.Lock()
	got := slices.Clone(observed)
	observationsMu.Unlock()
	if want := []string{"notwork.test.", "notwork.test."}; !slices.Equal(got, want) {
		t.Errorf("ordinary observer saw %v, want %v", got, want)
	}
	for _, tc := range []struct {
		name    string
		wantECH bool
	}{
		{scopedName, false},
		{"routed.test.", false},
		{"notwork.test.", true},
	} {
		r := scopedDNSExchange(t, addr, "tcp", tc.name, dns.TypeHTTPS, dns.RcodeSuccess)
		if len(r.Answer) != 1 {
			t.Fatalf("%s: want one HTTPS record, got %v", tc.name, r.Answer)
		}
		https, ok := r.Answer[0].(*dns.HTTPS)
		if !ok {
			t.Fatalf("%s: want HTTPS, got %v", tc.name, r.Answer[0])
		}
		hasECH := slices.ContainsFunc(https.Value, func(p dns.SVCBKeyValue) bool { return p.Key() == dns.SVCB_ECHCONFIG })
		hasALPN := slices.ContainsFunc(https.Value, func(p dns.SVCBKeyValue) bool { return p.Key() == dns.SVCB_ALPN })
		if hasECH != tc.wantECH || !hasALPN {
			t.Errorf("%s: want ECH=%t with ALPN retained, got %v", tc.name, tc.wantECH, https.Value)
		}
	}
}

func TestScopedDNSStartBindConflictAndRecovery(t *testing.T) {
	cfg := dnsfront.Config{DropAAAA: true}
	t.Run("no scope", func(t *testing.T) {
		d := &Daemon{cfg: &model.Config{}}
		if err := d.startScopedDNS(cfg); err != nil || d.dnsScoped != nil || d.dnsScopeResolver != nil {
			t.Fatalf("unconfigured scope started DNS: %v", err)
		}
	})
	t.Run("TCP conflict releases UDP and allows retry", func(t *testing.T) {
		packet, stream := listenDNSPair(t)
		defer stream.Close()
		if err := packet.Close(); err != nil {
			t.Fatal(err)
		}
		addr := stream.Addr().String()
		d := scopedDNSStartFixture("udp://127.0.0.1:1")
		d.cfg.OpenWrtScope.DNSListen = addr
		err := d.startScopedDNS(cfg)
		var op *net.OpError
		if !errors.Is(err, errScopedDNSListener) || !isScopedBindConflict(err, d.cfg.OpenWrtScope) ||
			!errors.As(err, &op) || op.Net != "tcp4" {
			t.Fatalf("expected a classified TCP bind conflict, got %v", err)
		}
		if d.dnsScoped != nil || d.dnsScopeResolver != nil {
			t.Fatal("failed start published a partial DNS scope")
		}
		check, err := net.ListenPacket("udp4", addr)
		if err != nil {
			t.Fatalf("TCP bind failure left UDP occupied: %v", err)
		}
		_ = check.Close()
		_ = stream.Close()
		if err := d.startScopedDNS(cfg); err != nil {
			t.Fatalf("retry after port was released: %v", err)
		}
		t.Cleanup(d.closeScopedDNSLocked)
		for _, transport := range []string{"udp", "tcp"} {
			r := scopedDNSExchange(t, addr, transport, "work.test.", dns.TypeAAAA, dns.RcodeSuccess)
			if len(r.Answer) != 0 {
				t.Errorf("%s: expected AAAA suppression after retry, got %v", transport, r)
			}
		}
	})
}

func TestScopedDNSStartPreventsFallbackToOrdinaryListener(t *testing.T) {
	// A non-TLS loopback service fails the direct encrypted retry promptly.
	nonTLS := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(nonTLS.Close)
	encrypted, err := model.ParseUpstream("tls://" + strings.TrimPrefix(nonTLS.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"cold open", "already bound"} {
		t.Run(path, func(t *testing.T) {
			ordinary := dnsfront.New(dnsfront.Config{
				Listen: "127.0.0.1:0", Blocked: func(string) bool { return true },
			})
			if err := ordinary.Start(); err != nil {
				t.Fatal(err)
			}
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
			if err := d.startScopedDNS(cfg); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(d.closeScopedDNSLocked)
			r := scopedDNSExchange(t, d.dnsScoped.Addr(), "udp", "outside.test.", dns.TypeA, dns.RcodeServerFailure)
			if len(r.Answer) != 0 || plaintextAttempts.Load() != 0 {
				t.Fatalf("scoped frontend sent plaintext DNS back to the ordinary frontend: %v", r)
			}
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
	if err := d.dns.Start(); err != nil {
		t.Fatal(err)
	}
	ordinaryAddr := d.dns.Addr()
	t.Cleanup(d.closeDNSLocked)
	if err := d.startScopedDNS(cfg); err != nil {
		t.Fatal(err)
	}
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
		t.Fatal("scoped query did not reach the selected upstream")
	}
	shutdownStarted := time.Now()
	if elapsed := shutdownStarted.Sub(queryStarted); elapsed >= cancelBudget {
		t.Fatalf("scoped query reached the upstream too late to test cancellation: %s", elapsed)
	}
	d.closeScopedDNSLocked()
	if elapsed := time.Since(queryStarted); elapsed >= cancelBudget {
		t.Errorf("scoped shutdown did not cancel the pending query within %s of query start (%s total, %s before shutdown)",
			cancelBudget, elapsed, shutdownStarted.Sub(queryStarted))
	}
	select {
	case r := <-result:
		// Retirement can close the stream or report SERVFAIL before closing it.
		if r != nil && (r.Rcode != dns.RcodeServerFailure || len(r.Answer) != 0) {
			t.Errorf("retired scoped stream returned more than an empty SERVFAIL: %v", r)
		}
	case <-time.After(2 * time.Second):
		t.Error("retired scoped stream remained open")
	}
	d.cfg.OpenWrtScope.DNSListen = addr
	if err := d.startScopedDNS(cfg); err != nil {
		t.Fatalf("reopen scoped listener: %v", err)
	}
	for _, transport := range []string{"udp", "tcp"} {
		for _, listen := range []string{ordinaryAddr, addr} {
			r := scopedDNSExchange(t, listen, transport, "work.test.", dns.TypeAAAA, dns.RcodeSuccess)
			if len(r.Answer) != 0 {
				t.Errorf("%s at %s: want empty AAAA response, got %v", transport, listen, r)
			}
		}
	}
}
