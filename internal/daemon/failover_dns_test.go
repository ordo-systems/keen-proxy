package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestFailoverUnknownPreservesActiveAndBlocksHysteresis(t *testing.T) {
	chain := []string{"vpn", model.TargetDirect}
	downAfter := 30 * time.Second
	upAfter := 60 * time.Second
	t0 := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	// Case 1: DNS failure alone never moves an active chain to Direct.
	hs := map[string]*health{"vpn": {}}
	hs["vpn"].recordUnknown("probe address probe.example did not resolve: SERVFAIL", t0)
	if got := pick(chain, "vpn", hs, t0.Add(5*time.Minute), downAfter, upAfter); got != "vpn" {
		t.Fatalf("unknown state switched active chain to %q", got)
	}

	// Case 2: A prior confirmed failure followed by unknown DNS cycles must not
	// accumulate time toward downAfter and must not move to Direct.
	hs["vpn"] = &health{}
	hs["vpn"].record(false, 0, "dial timeout", t0)
	hs["vpn"].recordUnknown("probe address probe.example did not resolve: SERVFAIL", t0.Add(15*time.Second))
	if got := pick(chain, "vpn", hs, t0.Add(2*time.Minute), downAfter, upAfter); got != "vpn" {
		t.Fatalf("unknown after prior failure switched active chain to %q", got)
	}
	// Last confirmed health result stays separate from the inconclusive diagnostic.
	if !hs["vpn"].known || hs["vpn"].ok || hs["vpn"].err != "dial timeout" || hs["vpn"].probeErr == "" {
		t.Fatalf("unexpected health state: %+v", hs["vpn"])
	}

	// Case 3: Confirmed failure after an unknown period restarts downAfter from
	// the new confirmed failure, then switches to Direct once downAfter elapses.
	tFail := t0.Add(2 * time.Minute)
	hs["vpn"].record(false, 0, "connection refused", tFail)
	if got := pick(chain, "vpn", hs, tFail.Add(downAfter-time.Second), downAfter, upAfter); got != "vpn" {
		t.Fatalf("switched before fresh downAfter elapsed: %q", got)
	}
	if got := pick(chain, "vpn", hs, tFail.Add(downAfter), downAfter, upAfter); got != model.TargetDirect {
		t.Fatalf("confirmed failure did not switch to direct after downAfter: %q", got)
	}

	// Case 4: Recovery after failover honors upAfter and unknown time does not count.
	tUp := tFail.Add(downAfter + time.Second)
	hs["vpn"].record(true, 10*time.Millisecond, "", tUp)
	hs["vpn"].recordUnknown("probe address probe.example did not resolve: SERVFAIL", tUp.Add(30*time.Second))
	if got := pick(chain, model.TargetDirect, hs, tUp.Add(5*time.Minute), downAfter, upAfter); got != model.TargetDirect {
		t.Fatalf("unknown state satisfied upAfter and switched to %q", got)
	}
	tUp2 := tUp.Add(5 * time.Minute)
	hs["vpn"].record(true, 10*time.Millisecond, "", tUp2)
	if got := pick(chain, model.TargetDirect, hs, tUp2.Add(upAfter-time.Second), downAfter, upAfter); got != model.TargetDirect {
		t.Fatalf("recovered before fresh upAfter elapsed: %q", got)
	}
	if got := pick(chain, model.TargetDirect, hs, tUp2.Add(upAfter), downAfter, upAfter); got != "vpn" {
		t.Fatalf("confirmed recovery did not return to vpn after upAfter: %q", got)
	}
}

func TestFailoverInfoExposesUnknownDiagnosticSeparately(t *testing.T) {
	t0 := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	d := &Daemon{
		cfg: &model.Config{
			Connections: []model.Connection{{ID: "vpn", Name: "VPN"}},
		},
		chains: []compile.FailoverChain{{ID: "vpn", Tag: "fc-vpn", Chain: []string{"vpn", model.TargetDirect}}},
		active: map[string]string{"vpn": "vpn"},
		health: map[string]*health{"vpn": {}},
	}
	d.health["vpn"].record(true, 25*time.Millisecond, "", t0)
	d.health["vpn"].recordUnknown("probe address probe.example did not resolve: protected DNS returned SERVFAIL", t0.Add(10*time.Second))

	d.mu.Lock()
	_, hs := d.failoverInfoLocked()
	d.mu.Unlock()

	got := hs["vpn"]
	if !got.OK || !got.Unknown || got.Latency != 25 || got.Error != "" || got.ProbeError == "" || !got.ProbeChecked.Equal(t0.Add(10*time.Second)) {
		t.Fatalf("unexpected ConnHealth snapshot: %+v", got)
	}
}

func TestResolveProbeHostUsesProtectedDNSWithoutSystemFallback(t *testing.T) {
	// Start a local protected DNS upstream and a separate system-fallback listener.
	var protectedHits, systemHits atomic.Int32
	protectedAddr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
		protectedHits.Add(1)
		resp := new(dns.Msg).SetReply(r)
		if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
			if r.Question[0].Name == "probe.example." {
				resp.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(127, 0, 0, 1),
				}}
			} else {
				resp.Rcode = dns.RcodeServerFailure
			}
		}
		_ = w.WriteMsg(resp)
	})
	systemAddr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
		systemHits.Add(1)
		resp := new(dns.Msg).SetReply(r)
		if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(198, 51, 100, 99),
			}}
		}
		_ = w.WriteMsg(resp)
	})

	pHost, pPort := splitHostPort(t, protectedAddr)

	// 1. Healthy protected upstream resolves probe.example.
	d := &Daemon{
		dns: dnsfront.New(dnsfront.Config{
			Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: pHost, Port: pPort}},
			Fallback:  systemAddr,
			Timeout:   time.Second,
		}),
	}
	t.Cleanup(func() { d.dns.Close() })

	addr, err := d.resolveProbeHost(context.Background(), "probe.example")
	if err != nil {
		t.Fatalf("resolveProbeHost failed: %v", err)
	}
	if addr != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("resolved %v, want 127.0.0.1", addr)
	}
	if protectedHits.Load() == 0 || systemHits.Load() != 0 {
		t.Fatalf("hits protected=%d system=%d", protectedHits.Load(), systemHits.Load())
	}

	// 2. When protected upstream fails (unreachable port), resolveProbeHost must
	// return probeDNSError and must NOT consult the system fallback resolver.
	deadPort := closedUDPPort(t)
	dDead := &Daemon{
		dns: dnsfront.New(dnsfront.Config{
			Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: "127.0.0.1", Port: deadPort}},
			Fallback:  systemAddr,
			Timeout:   150 * time.Millisecond,
		}),
	}
	t.Cleanup(func() { dDead.dns.Close() })

	_, err = dDead.resolveProbeHost(context.Background(), "probe.example")
	var dnsErr *probeDNSError
	if !errors.As(err, &dnsErr) {
		t.Fatalf("expected probeDNSError, got %v", err)
	}
	if systemHits.Load() != 0 {
		t.Fatalf("system fallback resolver was queried %d times", systemHits.Load())
	}
}

func TestProbeLiteralIPAndProtectedDNSFixture(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}

	// Start a minimal daemon engine with a direct outbound.
	d := newDirectProbeDaemon(t)

	// 1. Literal IP probe works even with d.dns == nil.
	if _, err := d.probe(context.Background(), "direct", fmt.Sprintf("http://127.0.0.1:%s/generate_204", portStr)); err != nil {
		t.Fatalf("literal IP probe failed: %v", err)
	}

	// 2. Named probe with no protected DNS returns probeDNSError (unknown).
	_, err = d.probe(context.Background(), "direct", fmt.Sprintf("http://probe.example:%s/generate_204", portStr))
	var dnsErr *probeDNSError
	if !errors.As(err, &dnsErr) {
		t.Fatalf("expected probeDNSError without protected DNS, got %v", err)
	}

	// 3. Named probe with local protected DNS fixture succeeds.
	dnsAddr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg).SetReply(r)
		if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(127, 0, 0, 1),
			}}
		}
		_ = w.WriteMsg(resp)
	})
	dHost, dPort := splitHostPort(t, dnsAddr)
	d.mu.Lock()
	d.dns = dnsfront.New(dnsfront.Config{
		Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: dHost, Port: dPort}},
		Timeout:   time.Second,
	})
	d.mu.Unlock()
	t.Cleanup(func() { d.dns.Close() })

	if _, err := d.probe(context.Background(), "direct", fmt.Sprintf("http://probe.example:%s/generate_204", portStr)); err != nil {
		t.Fatalf("protected DNS probe failed: %v", err)
	}
}

func startTestUDPResolver(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func splitHostPort(t *testing.T, addr string) (string, uint16) {
	t.Helper()
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return ap.Addr().String(), ap.Port()
}

func closedUDPPort(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port := splitHostPort(t, pc.LocalAddr().String())
	_ = pc.Close()
	return port
}

func newDirectProbeDaemon(t *testing.T) *Daemon {
	t.Helper()
	return newMultiDirectProbeDaemon(t, "direct")
}

func newMultiDirectProbeDaemon(t *testing.T, ids ...string) *Daemon {
	t.Helper()
	cfg := &model.Config{}
	outbounds := make([]string, 0, len(ids))
	for _, id := range ids {
		cfg.Connections = append(cfg.Connections, model.Connection{ID: id, Name: id, Type: model.ConnLink, Link: "socks5://127.0.0.1:1"})
		outbounds = append(outbounds, fmt.Sprintf(`{"type":"direct","tag":%q}`, id))
	}
	d := &Daemon{}
	raw := fmt.Sprintf(`{"log":{"disabled":true},"outbounds":[%s]}`, strings.Join(outbounds, ","))
	if _, err := d.eng.Apply([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.eng.Close() })
	d.live.Store(cfg)
	return d
}

func TestResolveProbeHostAcceptsMixedCaseQuestion(t *testing.T) {
	dnsAddr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg).SetReply(r)
		if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
			if strings.EqualFold(r.Question[0].Name, "probe.example.") {
				resp.Question[0].Name = "PrObE.ExAmPlE."
				resp.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: "PrObE.ExAmPlE.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(127, 0, 0, 1),
				}}
			} else {
				resp.Question[0].Name = "other.example."
				resp.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: "other.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(127, 0, 0, 1),
				}}
			}
		}
		_ = w.WriteMsg(resp)
	})
	pHost, pPort := splitHostPort(t, dnsAddr)
	d := &Daemon{
		dns: dnsfront.New(dnsfront.Config{
			Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: pHost, Port: pPort}},
			Timeout:   time.Second,
		}),
	}
	t.Cleanup(func() { d.dns.Close() })

	addr, err := d.resolveProbeHost(context.Background(), "probe.example")
	if err != nil {
		t.Fatalf("mixed-case question was rejected: %v", err)
	}
	if addr != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("resolved %v, want 127.0.0.1", addr)
	}

	_, err = d.resolveProbeHost(context.Background(), "mismatch.example")
	var dnsErr *probeDNSError
	if !errors.As(err, &dnsErr) {
		t.Fatalf("expected probeDNSError for mismatched question name, got %v", err)
	}
}

func TestProbeAllResolvesNamedTargetOncePerCycle(t *testing.T) {
	var httpHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	probeURL := fmt.Sprintf("http://probe.example:%s/generate_204", portStr)
	members := []string{"m1", "m2", "m3"}
	d := newMultiDirectProbeDaemon(t, members...)

	// 1. Healthy DNS resolves once across all members; each member runs its own HTTP probe.
	var dnsHits atomic.Int32
	dnsAddr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
		dnsHits.Add(1)
		resp := new(dns.Msg).SetReply(r)
		if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(127, 0, 0, 1),
			}}
		}
		_ = w.WriteMsg(resp)
	})
	dHost, dPort := splitHostPort(t, dnsAddr)
	d.mu.Lock()
	d.dns = dnsfront.New(dnsfront.Config{
		Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: dHost, Port: dPort}},
		Timeout:   time.Second,
	})
	d.mu.Unlock()
	t.Cleanup(func() { d.dns.Close() })

	results := d.probeAll(context.Background(), members, model.Failover{URL: probeURL, Interval: 5})
	if got := dnsHits.Load(); got != 1 {
		t.Fatalf("DNS exchanges = %d, want 1", got)
	}
	if got := httpHits.Load(); got != int32(len(members)) {
		t.Fatalf("HTTP probes = %d, want %d", got, len(members))
	}
	for _, id := range members {
		r, ok := results[id]
		if !ok || r.err != nil || r.unknown {
			t.Fatalf("member %s unexpected result: %+v (present=%v)", id, r, ok)
		}
	}

	// 2. On DNS failure for an uncached host, all members record unknown without starting outbound HTTP dials.
	var failDNSHits atomic.Int32
	httpHits.Store(0)
	failDNSAddr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
		failDNSHits.Add(1)
		resp := new(dns.Msg).SetReply(r)
		resp.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(resp)
	})
	fHost, fPort := splitHostPort(t, failDNSAddr)
	failDNS := dnsfront.New(dnsfront.Config{
		Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: fHost, Port: fPort}},
		Timeout:   time.Second,
	})
	t.Cleanup(func() { failDNS.Close() })
	d.mu.Lock()
	d.dns = failDNS
	d.mu.Unlock()

	uncachedURL := fmt.Sprintf("http://uncached.example:%s/generate_204", portStr)
	results = d.probeAll(context.Background(), members, model.Failover{URL: uncachedURL, Interval: 5})
	if got := failDNSHits.Load(); got != 1 {
		t.Fatalf("failed DNS exchanges = %d, want 1", got)
	}
	if got := httpHits.Load(); got != 0 {
		t.Fatalf("HTTP probes started on DNS failure = %d, want 0", got)
	}
	for _, id := range members {
		r, ok := results[id]
		if !ok || !r.unknown || r.err == nil {
			t.Fatalf("member %s expected unknown error, got %+v (present=%v)", id, r, ok)
		}
	}
}

func TestProbeAllSeparatesDNSAndOutboundDeadlines(t *testing.T) {
	var httpHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		time.Sleep(180 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	probeURL := fmt.Sprintf("http://probe.example:%s/generate_204", portStr)

	dnsAddr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(180 * time.Millisecond)
		resp := new(dns.Msg).SetReply(r)
		if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(127, 0, 0, 1),
			}}
		}
		_ = w.WriteMsg(resp)
	})
	dHost, dPort := splitHostPort(t, dnsAddr)

	d := newMultiDirectProbeDaemon(t, "vpn")
	d.dns = dnsfront.New(dnsfront.Config{
		Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: dHost, Port: dPort}},
		Timeout:   time.Second,
	})
	t.Cleanup(func() { d.dns.Close() })

	// 1. Slow-but-successful DNS (180ms < 300ms) still leaves the outbound its full
	// 300ms budget (180ms < 300ms), even though combined time (360ms) exceeds 300ms.
	res := d.probeAllWithTimeouts(context.Background(), []string{"vpn"}, probeURL, 300*time.Millisecond, 300*time.Millisecond)
	if r := res["vpn"]; r.err != nil || r.unknown {
		t.Fatalf("slow-but-successful DNS caused outbound probe failure: %+v", r)
	}
	hs := map[string]*health{"vpn": {}}
	t0 := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	hs["vpn"].record(res["vpn"].err == nil, res["vpn"].latency, errText(res["vpn"].err), t0)
	if got := pick([]string{"vpn", model.TargetDirect}, "vpn", hs, t0.Add(time.Minute), 30*time.Second, 60*time.Second); got != "vpn" {
		t.Fatalf("healthy outbound after slow DNS switched to %q", got)
	}

	// 2. When DNS exceeds its bounded deadline for an uncached host, record
	// unknown without starting outbound HTTP dials and never switch to Direct.
	httpHits.Store(0)
	uncachedURL := fmt.Sprintf("http://uncached-timeout.example:%s/generate_204", portStr)
	res = d.probeAllWithTimeouts(context.Background(), []string{"vpn"}, uncachedURL, 60*time.Millisecond, 300*time.Millisecond)
	if r := res["vpn"]; !r.unknown || r.err == nil {
		t.Fatalf("DNS timeout expected unknown error, got %+v", r)
	}
	if got := httpHits.Load(); got != 0 {
		t.Fatalf("HTTP probe started after DNS timeout = %d, want 0", got)
	}
	hs["vpn"].recordUnknown(errText(res["vpn"].err), t0.Add(10*time.Second))
	if got := pick([]string{"vpn", model.TargetDirect}, "vpn", hs, t0.Add(5*time.Minute), 30*time.Second, 60*time.Second); got != "vpn" {
		t.Fatalf("DNS timeout switched active chain to %q", got)
	}
}

func TestFailoverBreaksDeadlockWhenDNSRoutesThroughChain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	probeURL := fmt.Sprintf("http://probe.example:%s/generate_204", portStr)

	// Model a failover chain vpnA -> vpnB where protected DNS is routed through
	// the same chain selector. While vpnA is active and dead, protected DNS fails.
	d := newMultiDirectProbeDaemon(t, "vpnA", "vpnB")
	d.log = slog.New(slog.DiscardHandler)
	d.journals = journal.NewSet("")
	d.cfg = &model.Config{
		Connections: []model.Connection{
			{ID: "vpnA", Name: "VPN A"},
			{ID: "vpnB", Name: "VPN B"},
		},
		Failover: model.Failover{
			URL:       probeURL,
			Interval:  5,
			DownAfter: 30,
			UpAfter:   60,
		},
	}
	d.chains = []compile.FailoverChain{{ID: "vpnA", Tag: "fc-vpnA", Chain: []string{"vpnA", "vpnB"}}}
	d.active = map[string]string{"vpnA": "vpnA"}
	d.health = map[string]*health{"vpnA": {}, "vpnB": {}}
	d.allDown = map[string]bool{}
	initialRaw := `{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"vpnA"},{"type":"direct","tag":"vpnB"},{"type":"selector","tag":"fc-vpnA","outbounds":["vpnA","vpnB"],"default":"vpnA"}]}`
	if _, err := d.eng.Apply([]byte(initialRaw)); err != nil {
		t.Fatal(err)
	}

	var vpnAAlive atomic.Bool
	vpnAAlive.Store(true)
	var dnsSuccess atomic.Int32
	dnsAddr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
		d.mu.Lock()
		active := d.active["vpnA"]
		d.mu.Unlock()
		resp := new(dns.Msg).SetReply(r)
		if active == "vpnA" && !vpnAAlive.Load() {
			resp.Rcode = dns.RcodeServerFailure
			_ = w.WriteMsg(resp)
			return
		}
		if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
			dnsSuccess.Add(1)
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(127, 0, 0, 1),
			}}
		}
		_ = w.WriteMsg(resp)
	})
	dHost, dPort := splitHostPort(t, dnsAddr)
	d.dns = dnsfront.New(dnsfront.Config{
		Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: dHost, Port: dPort}},
		Timeout:   time.Second,
	})
	t.Cleanup(func() { d.dns.Close() })

	t0 := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	applyResults := func(res map[string]probeResult, now time.Time) {
		d.mu.Lock()
		for id, r := range res {
			h := d.health[id]
			if r.unknown {
				h.recordUnknown(errText(r.err), now)
			} else {
				h.record(r.err == nil, r.latency, errText(r.err), now)
			}
		}
		d.switchLocked(now)
		d.mu.Unlock()
	}

	// 1. Initial healthy cycle resolves and caches probe.example -> 127.0.0.1.
	res := d.probeAll(context.Background(), []string{"vpnA", "vpnB"}, d.cfg.Failover)
	if res["vpnA"].err != nil || res["vpnB"].err != nil {
		t.Fatalf("initial cycle failed: %+v", res)
	}
	applyResults(res, t0)
	if d.active["vpnA"] != "vpnA" {
		t.Fatalf("expected vpnA active initially, got %q", d.active["vpnA"])
	}

	// 2. vpnA dies: replace vpnA outbound with a dead local SOCKS5 port and fail DNS through vpnA.
	deadPort := closedUDPPort(t)
	vpnAAlive.Store(false)
	raw := fmt.Sprintf(`{"log":{"disabled":true},"outbounds":[{"type":"socks","tag":"vpnA","server":"127.0.0.1","server_port":%d},{"type":"direct","tag":"vpnB"},{"type":"selector","tag":"fc-vpnA","outbounds":["vpnA","vpnB"],"default":"vpnA"}]}`, deadPort)
	if _, err := d.eng.Apply([]byte(raw)); err != nil {
		t.Fatal(err)
	}

	// Probe cycles while DNS is broken through dead vpnA must reuse the cached IP,
	// detect vpnA down and vpnB healthy, and switch active to vpnB after DownAfter.
	res1 := d.probeAll(context.Background(), []string{"vpnA", "vpnB"}, d.cfg.Failover)
	if res1["vpnA"].unknown || res1["vpnA"].err == nil {
		t.Fatalf("expected confirmed failure on dead vpnA via cached probe IP, got %+v", res1["vpnA"])
	}
	if res1["vpnB"].unknown || res1["vpnB"].err != nil {
		t.Fatalf("expected confirmed success on healthy vpnB via cached probe IP, got %+v", res1["vpnB"])
	}
	applyResults(res1, t0.Add(5*time.Second))

	res2 := d.probeAll(context.Background(), []string{"vpnA", "vpnB"}, d.cfg.Failover)
	applyResults(res2, t0.Add(40*time.Second))

	d.mu.Lock()
	gotActive := d.active["vpnA"]
	d.mu.Unlock()
	if gotActive != "vpnB" {
		t.Fatalf("failover deadlocked on %q instead of switching to vpnB", gotActive)
	}

	// 3. Once switched to vpnB, protected DNS routed through the chain succeeds again.
	before := dnsSuccess.Load()
	res3 := d.probeAll(context.Background(), []string{"vpnA", "vpnB"}, d.cfg.Failover)
	if res3["vpnB"].err != nil || dnsSuccess.Load() <= before {
		t.Fatalf("DNS did not recover after failover to vpnB: res=%+v dnsSuccess=%d->%d", res3, before, dnsSuccess.Load())
	}
}
