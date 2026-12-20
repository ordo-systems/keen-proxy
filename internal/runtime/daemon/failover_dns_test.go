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
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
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
		failover: failoverRuntime{
			chains: []compile.FailoverChain{{ID: "vpn", Tag: "fc-vpn", Chain: []string{"vpn", model.TargetDirect}}},
			active: map[string]string{"vpn": "vpn"},
			health: map[string]*health{"vpn": {}},
		},
	}
	d.failover.healthLocked("vpn").record(true, 25*time.Millisecond, "", t0)
	d.failover.healthLocked("vpn").recordUnknown("probe address probe.example did not resolve: protected DNS returned SERVFAIL", t0.Add(10*time.Second))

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
		interceptionRuntime: interceptionRuntime{
			dns: dnsfront.New(dnsfront.Config{
				Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: pHost, Port: pPort}},
				Fallback:  systemAddr,
				Timeout:   time.Second,
			}),
		},
	}
	t.Cleanup(func() { d.dns.Close() })

	addr, err := d.resolveProbeHost(context.Background(), "probe.example", 0)
	if err != nil {
		t.Fatalf("resolveProbeHost failed: %v", err)
	}
	if addr.ip != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("resolved %v, want 127.0.0.1", addr.ip)
	}
	if protectedHits.Load() == 0 || systemHits.Load() != 0 {
		t.Fatalf("hits protected=%d system=%d", protectedHits.Load(), systemHits.Load())
	}

	// 2. When protected upstream fails (unreachable port), resolveProbeHost must
	// return probeDNSError and must NOT consult the system fallback resolver.
	deadPort := closedUDPPort(t)
	dDead := &Daemon{
		interceptionRuntime: interceptionRuntime{
			dns: dnsfront.New(dnsfront.Config{
				Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: "127.0.0.1", Port: deadPort}},
				Fallback:  systemAddr,
				Timeout:   150 * time.Millisecond,
			}),
		},
	}
	t.Cleanup(func() { dDead.dns.Close() })

	_, err = dDead.resolveProbeHost(context.Background(), "probe.example", 0)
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
		interceptionRuntime: interceptionRuntime{
			dns: dnsfront.New(dnsfront.Config{
				Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: pHost, Port: pPort}},
				Timeout:   time.Second,
			}),
		},
	}
	t.Cleanup(func() { d.dns.Close() })

	addr, err := d.resolveProbeHost(context.Background(), "probe.example", 0)
	if err != nil {
		t.Fatalf("mixed-case question was rejected: %v", err)
	}
	if addr.ip != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("resolved %v, want 127.0.0.1", addr.ip)
	}

	_, err = d.resolveProbeHost(context.Background(), "mismatch.example", 0)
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

	results := d.probeAll(context.Background(), members, model.Failover{URL: probeURL, Interval: 5}, 0)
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
	results = d.probeAll(context.Background(), members, model.Failover{URL: uncachedURL, Interval: 5}, 0)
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
	res := d.probeAllWithTimeouts(context.Background(), []string{"vpn"}, probeURL, 0, 300*time.Millisecond, 300*time.Millisecond)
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
	res = d.probeAllWithTimeouts(context.Background(), []string{"vpn"}, uncachedURL, 0, 60*time.Millisecond, 300*time.Millisecond)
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

func TestProbeAllOnlyReusesCurrentDNSAnswer(t *testing.T) {
	for _, tt := range []struct {
		name       string
		aTTL       uint32
		alias      bool
		cnameTTL   uint32
		cold       bool
		warm       bool
		expire     bool
		delayReply bool
		delayRoute bool
		replaceDNS bool
		changeHost bool
	}{
		{name: "cold", cold: true},
		{name: "valid", aTTL: 60, warm: true},
		{name: "A expires during failed lookup", aTTL: 1, expire: true},
		{name: "CNAME expires before A", aTTL: 60, alias: true, cnameTTL: 1, expire: true},
		{name: "TTL starts at receipt not query", aTTL: 1, delayReply: true, warm: true},
		{name: "TTL runs during route callback", aTTL: 1, delayRoute: true},
		{name: "zero A TTL", aTTL: 0},
		{name: "zero CNAME TTL", aTTL: 60, alias: true, cnameTTL: 0},
		{name: "resolver replaced", aTTL: 60, replaceDNS: true},
		{name: "host changed and changed back", aTTL: 60, changeHost: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var httpHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				httpHits.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(srv.Close)
			probeURL := strings.Replace(srv.URL, "127.0.0.1", "probe.example", 1)
			d := newMultiDirectProbeDaemon(t, "vpn")
			var dnsUp atomic.Bool
			dnsUp.Store(!tt.cold)
			addr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
				resp := new(dns.Msg).SetReply(r)
				if !dnsUp.Load() || r.Question[0].Name != "probe.example." {
					if tt.expire {
						time.Sleep(1100 * time.Millisecond)
					}
					resp.Rcode = dns.RcodeServerFailure
				} else {
					if tt.delayReply {
						time.Sleep(1100 * time.Millisecond)
					}
					owner := r.Question[0].Name
					if tt.alias {
						resp.Answer = append(resp.Answer, &dns.CNAME{
							Hdr:    dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: tt.cnameTTL},
							Target: "target.example.",
						})
						owner = "target.example."
					}
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: tt.aTTL},
						A:   net.IPv4(127, 0, 0, 1),
					})
				}
				_ = w.WriteMsg(resp)
			})
			host, port := splitHostPort(t, addr)
			newDNS := func() *dnsfront.Server {
				s := dnsfront.New(dnsfront.Config{
					Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: host, Port: port}},
					Timeout:   3 * time.Second,
					OnRoute: func(string) {
						if tt.delayRoute && dnsUp.Load() {
							time.Sleep(1100 * time.Millisecond)
						}
					},
				})
				t.Cleanup(func() { _ = s.Close() })
				return s
			}
			d.dns = newDNS()
			probe := func(url string) probeResult {
				return d.probeAllWithTimeouts(t.Context(), []string{"vpn"}, url, 0, 3*time.Second, time.Second)["vpn"]
			}
			if !tt.cold {
				r := probe(probeURL)
				if tt.delayRoute {
					if !r.unknown || r.err == nil || httpHits.Load() != 0 {
						t.Fatalf("answer expired before first probe: %+v, HTTP hits=%d", r, httpHits.Load())
					}
				} else if r.err != nil || r.unknown || httpHits.Load() != 1 {
					t.Fatalf("fresh DNS should allow one probe: %+v, HTTP hits=%d", r, httpHits.Load())
				}
			}
			if tt.replaceDNS {
				d.dns = newDNS()
			}
			if tt.changeHost {
				if r := probe(strings.Replace(probeURL, "probe.example", "other.example", 1)); !r.unknown {
					t.Fatalf("new hostname got a confirmed probe: %+v", r)
				}
			}
			dnsUp.Store(false)
			httpHits.Store(0)
			r := probe(probeURL)
			if tt.warm {
				if r.err != nil || r.unknown || httpHits.Load() != 1 {
					t.Fatalf("still-valid answer should allow one warm probe: %+v, HTTP hits=%d", r, httpHits.Load())
				}
				return
			}
			if !r.unknown || r.err == nil || httpHits.Load() != 0 {
				t.Fatalf("want unknown without outbound probe: %+v, HTTP hits=%d", r, httpHits.Load())
			}
			now := time.Now()
			h := &health{}
			if !tt.cold {
				h.record(false, 0, "dial timeout", now.Add(-time.Minute))
			}
			h.recordUnknown(errText(r.err), now)
			if got := pick([]string{"vpn", model.TargetDirect}, "vpn", map[string]*health{"vpn": h}, now, 30*time.Second, time.Minute); got != "vpn" {
				t.Fatalf("unknown DNS switched the chain to %q", got)
			}
		})
	}
}

func TestProbeHostRejectsAnswerFromReplacedResolver(t *testing.T) {
	addr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg).SetReply(r)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(127, 0, 0, 1),
		}}
		_ = w.WriteMsg(resp)
	})
	host, port := splitHostPort(t, addr)
	replacement := dnsfront.New(dnsfront.Config{})
	t.Cleanup(func() { _ = replacement.Close() })
	d := &Daemon{}
	old := dnsfront.New(dnsfront.Config{
		Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: host, Port: port}},
		// Replace the resolver after upstream receipt but before the lookup returns.
		OnRoute: func(string) {
			d.mu.Lock()
			d.dns = replacement
			d.mu.Unlock()
		},
	})
	t.Cleanup(func() { _ = old.Close() })
	d.dns = old
	for range 2 {
		_, err := d.resolveProbeTarget(t.Context(), "http://probe.example/", 0)
		var dnsErr *probeDNSError
		if !errors.As(err, &dnsErr) {
			t.Fatalf("expected unknown after resolver replacement, got %v", err)
		}
	}
}

func TestFailoverDiscardsProbeCycleAfterDependencyReplacement(t *testing.T) {
	for _, dependency := range []string{"engine", "resolver", "config"} {
		t.Run(dependency, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			entered := make(chan struct{}, 2)
			replaced := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				select {
				case entered <- struct{}{}:
				default:
				}
				select {
				case <-replaced:
				case <-ctx.Done():
				}
				cancel() // Stop after this deliberately aborted HTTP cycle.
				panic(http.ErrAbortHandler)
			}))
			t.Cleanup(srv.Close)
			d := newMultiDirectProbeDaemon(t, "vpn", "keep")
			d.cfg = d.live.Load()
			d.cfg.Revision = "fixture:old"
			d.cfg.Failover = model.Failover{
				URL: strings.Replace(srv.URL, "127.0.0.1", "probe.example", 1), Interval: 60, DownAfter: 30, UpAfter: 60,
			}
			d.log = slog.New(slog.DiscardHandler)
			d.journals = journal.NewSet("")
			d.failover.setChainsLocked([]compile.FailoverChain{{ID: "vpn", Tag: "fc-vpn", Chain: []string{"vpn", model.TargetDirect}}})
			d.failover.active = map[string]string{"vpn": "vpn"}
			previous := time.Now().Add(-time.Minute)
			h := &health{}
			h.record(false, 0, "previous failure", previous)
			d.failover.health = map[string]*health{"vpn": h}
			d.failover.allDown = map[string]bool{}
			oldCfg := d.cfg
			raw := `{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"vpn"},{"type":"direct","tag":"keep"},{"type":"direct","tag":"direct"},{"type":"selector","tag":"fc-vpn","outbounds":["vpn","direct"],"default":"vpn"}]}`
			if _, err := d.eng.Apply([]byte(raw)); err != nil {
				t.Fatal(err)
			}
			dnsAddr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
				resp := new(dns.Msg).SetReply(r)
				resp.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(127, 0, 0, 1),
				}}
				_ = w.WriteMsg(resp)
			})
			host, port := splitHostPort(t, dnsAddr)
			resolver := dnsfront.New(dnsfront.Config{
				Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: host, Port: port}},
			})
			t.Cleanup(func() { _ = resolver.Close() })
			d.dns = resolver

			done := make(chan struct{})
			go func() {
				d.runFailover(ctx)
				close(done)
			}()
			defer func() {
				cancel()
				<-done
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("outbound HTTP probe never started")
			}

			d.mu.Lock()
			switch dependency {
			case "engine":
				// This publishes a distinct engine generation with the same chain.
				restarted, err := d.eng.Apply([]byte(raw + "\n"))
				if err != nil || !restarted {
					d.mu.Unlock()
					t.Fatalf("replace engine: restarted=%v, err=%v", restarted, err)
				}
			case "resolver":
				d.dns = dnsfront.New(dnsfront.Config{})
				t.Cleanup(func() { _ = d.dns.Close() })
			case "config":
				generation, resolver, targetGeneration := d.eng.Generation(), d.dns, d.failover.probeGenerationLocked()
				next := d.cfg.Clone()
				next.Revision = "fixture:new"
				next.Connections[0].Disabled = true
				d.cfg = next
				d.live.Store(next)
				if d.eng.Generation() != generation || d.dns != resolver || d.failover.probeGenerationLocked() != targetGeneration {
					d.mu.Unlock()
					t.Fatal("config swap changed engine, resolver, or target generation")
				}
			}
			d.mu.Unlock()
			close(replaced)
			<-done
			if dependency == "config" {
				if oldCfg == d.cfg || oldCfg.Revision != "fixture:old" || oldCfg.Connections[0].Disabled ||
					d.cfg.Revision != "fixture:new" || !d.cfg.Connections[0].Disabled {
					t.Errorf("config swap aliased or mutated old snapshot: old=%+v new=%+v", oldCfg, d.cfg)
				}
				if keep := d.failover.healthLocked("keep"); keep == nil || (keep.checked.IsZero() && keep.probeChecked.IsZero()) {
					t.Errorf("config swap cycle did not commit eligible keep health: %+v", keep)
				}
			} else {
				if active := d.failover.activeLocked("vpn"); active != "vpn" {
					t.Errorf("obsolete HTTP cycle switched selector to %q", active)
				}
				if d.failover.healthLocked("keep") != nil {
					t.Errorf("rejected dependency cycle published keep health: %+v", d.failover.healthLocked("keep"))
				}
			}
			if !h.checked.Equal(previous) || h.unknown {
				t.Errorf("obsolete HTTP cycle changed last confirmed health: %+v", h)
			}
		})
	}
}

func TestFailoverApplyChangesProbeTargetWithoutRestart(t *testing.T) {
	for _, mode := range []string{"commit", "change back", "late DNS", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			holdMemoryLimit(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			entered := make(chan struct{})
			release := make(chan struct{})
			var httpHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if httpHits.Add(1) != 1 || mode == "late DNS" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
				}
				cancel() // Stop after this deliberately aborted HTTP cycle.
				panic(http.ErrAbortHandler)
			}))
			t.Cleanup(srv.Close)

			var dnsUp atomic.Bool
			var dnsHits atomic.Int32
			dnsUp.Store(true)
			resolverAddr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
				resp := new(dns.Msg).SetReply(r)
				if dnsHits.Add(1) == 1 && mode == "late DNS" {
					close(entered)
					select {
					case <-release:
					case <-ctx.Done():
					}
				}
				if dnsUp.Load() {
					resp.Answer = []dns.RR{&dns.A{
						Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.IPv4(127, 0, 0, 1),
					}}
				} else {
					resp.Rcode = dns.RcodeServerFailure
				}
				_ = w.WriteMsg(resp)
			})
			runner := &failedRestoreSequence{}
			d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
			t.Cleanup(d.shutdown)
			cfg := quietConfig(t)
			cfg.Connections = []model.Connection{{
				ID: "vpn", Type: model.ConnSingBox, Fallback: model.TargetDirect,
				Outbound: map[string]any{"type": "direct"},
			}}
			cfg.DNS.Upstreams = []string{"udp://" + resolverAddr}
			oldURL := strings.Replace(srv.URL, "127.0.0.1", "probe.example", 1) + "/old"
			newURL := strings.TrimSuffix(oldURL, "/old") + "/new"
			cfg.Failover = model.Failover{URL: oldURL, Interval: 1, DownAfter: 30, UpAfter: 60}
			if err := d.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			core, resolver := d.eng.Generation(), d.dns
			oldGeneration := d.failover.probeGenerationLocked()
			previous := time.Now().Add(-time.Minute)
			h := &health{}
			h.record(false, 0, "old target failure", previous)
			d.failover.health["vpn"] = h

			done := make(chan struct{})
			var oldResult probeResult
			go func() {
				if mode == "late DNS" {
					oldResult = d.probeAllWithTimeouts(ctx, []string{"vpn"}, oldURL, oldGeneration, 3*time.Second, time.Second)["vpn"]
				} else {
					d.runFailover(ctx)
				}
				close(done)
			}()
			defer func() {
				cancel()
				<-done
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("old probe cycle never started")
			}

			draft := d.Config()
			draft.Failover.URL = newURL
			wantURL := newURL
			if mode == "rollback" {
				fail := errors.New("fixture restore failure")
				runner.errs = []error{fail}
				if err := d.Apply(ctx, draft); !errors.Is(err, fail) {
					t.Fatalf("want firewall failure, got %v", err)
				}
				wantURL = oldURL
			} else {
				if err := d.Apply(ctx, draft); err != nil {
					t.Fatal(err)
				}
				if mode == "change back" {
					draft = d.Config()
					draft.Failover.URL = oldURL
					if err := d.Apply(ctx, draft); err != nil {
						t.Fatal(err)
					}
					wantURL = oldURL
				}
			}
			if d.eng.Generation() != core || d.dns != resolver || d.Config().Failover.URL != wantURL {
				t.Fatal("URL-only Apply must keep the same core and resolver and expose the committed URL")
			}

			if mode != "rollback" {
				close(release)
				<-done
			}
			wantHTTPHits := int32(1)
			if mode == "late DNS" {
				wantHTTPHits = 0
				if !oldResult.unknown || oldResult.err == nil {
					t.Errorf("late DNS supplied a target for the obsolete cycle: %+v", oldResult)
				}
			}
			st := d.Status(t.Context())
			if got := st.Failover["vpn"].Active; got != "vpn" {
				t.Errorf("obsolete target switched selector to %q", got)
			}
			got, ok := st.Health["vpn"]
			if mode == "rollback" {
				if !ok || !got.Checked.Equal(previous) || got.Error != "old target failure" {
					t.Errorf("rejected target erased the original health: %+v", got)
				}
			} else if ok {
				t.Errorf("old target health survived URL change: %+v", got)
			}

			dnsUp.Store(false)
			r := d.probeAllWithTimeouts(t.Context(), []string{"vpn"}, wantURL, d.failover.probeGenerationLocked(), time.Second, time.Second)["vpn"]
			if mode == "rollback" {
				if r.err != nil || r.unknown || httpHits.Load() != 2 {
					t.Errorf("rollback lost original target cache: %+v; HTTP hits=%d", r, httpHits.Load())
				}
			} else if !r.unknown || r.err == nil || httpHits.Load() != wantHTTPHits {
				t.Errorf("changed URL reused original target cache: %+v; HTTP hits=%d", r, httpHits.Load())
			}
		})
	}
}

func TestManualDNSRecoveryFromBackup(t *testing.T) {
	d := New(Options{})
	d.cfg = &model.Config{DNS: model.DNS{Route: "connection", Connection: "feed"}}
	for _, id := range []string{"a", "b", "c", "other"} {
		d.cfg.Connections = append(d.cfg.Connections, model.Connection{ID: id, Subscription: "feed"})
	}
	d.cfg.Subscriptions = []model.Subscription{{ID: "feed", Mode: model.SubscriptionManual}}
	d.subscriptions.subChains = []compile.SubscriptionChain{{
		ID: "feed", Tag: "subscription-feed", Mode: model.SubscriptionManual,
		ManualOrder: []string{"a", "c", "b"}, Members: []string{"a", "b", "c", "other"},
	}}
	d.failover.setActiveLocked("feed", "b")
	_, targets := d.dnsRecoveryChainLocked()
	if !slices.Equal(targets, []string{"b", "a", "c"}) || !slices.Equal(d.subscriptions.subChains[0].ManualOrder, []string{"a", "c", "b"}) {
		t.Fatalf("recovery targets %v, configured order %v", targets, d.subscriptions.subChains[0].ManualOrder)
	}
}

func TestFailoverBreaksDeadlockWhenDNSRoutesThroughChain(t *testing.T) {
	for _, tt := range []struct {
		name               string
		ttl                uint32
		expire, restartDNS bool
		strict, allDead    bool
		routerBackup       bool
		manualFeed         bool
	}{
		{name: "still-valid answer", ttl: 60, strict: true},
		{name: "expired between confirmed failure and down_after", ttl: 2, expire: true, strict: true},
		{name: "manual feed with expired answer", ttl: 2, expire: true, strict: true, manualFeed: true},
		{name: "zero TTL"},
		{name: "same policy resolver restart", ttl: 60, restartDNS: true},
		{name: "all VPNs dead never selects Direct", allDead: true},
		{name: "unavailable router VPN backup", strict: true, routerBackup: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(srv.Close)
			ids := []string{"vpnA", "vpnB", "unrelated"}
			d := newMultiDirectProbeDaemon(t, ids...)
			d.log = slog.New(slog.DiscardHandler)
			d.journals = journal.NewSet("")
			d.cfg = d.live.Load()
			d.cfg.Connections[0].Fallback = "vpnB"
			if tt.routerBackup {
				// For normal probes the synthetic engine below deliberately has a
				// reachable ordinary direct outbound under this profile's tag.
				vpn := &d.cfg.Connections[1]
				vpn.Type = model.ConnSingBox
				vpn.Link = ""
				vpn.Outbound = map[string]any{"type": "direct", "bind_interface": "kp-no-test-vpn"}
			}
			d.cfg.Failover = model.Failover{
				URL: strings.Replace(srv.URL, "127.0.0.1", "probe.example", 1), Interval: 1, DownAfter: 4, UpAfter: 60,
			}
			chain := []string{"vpnA", "vpnB"}
			failure := "strict"
			if !tt.strict {
				chain = append(chain, model.TargetDirect)
				failure = "direct"
			}
			d.failover.setChainsLocked([]compile.FailoverChain{
				{ID: "vpnA", Tag: "fc-vpnA", Chain: chain},
				{ID: "unrelated", Tag: "fc-unrelated", Chain: []string{"unrelated", "vpnA", model.TargetDirect}},
			})
			d.failover.active = map[string]string{"vpnA": "vpnA", "unrelated": "vpnA"}
			if tt.manualFeed {
				d.failover.setChainsLocked(d.failover.chainsLocked()[1:])
				d.failover.deleteActiveLocked("vpnA")
				d.failover.setActiveLocked("feed", "vpnA")
				d.subscriptions.subChains = []compile.SubscriptionChain{{
					ID: "feed", Tag: "fc-vpnA", Mode: model.SubscriptionManual,
					Selected: "vpnA", Members: ids, ManualOrder: chain,
				}}
			}
			d.failover.health = map[string]*health{}
			d.failover.allDown = map[string]bool{}
			installOutbounds := func(a, b string) {
				t.Helper()
				raw := fmt.Sprintf(`{"log":{"disabled":true},"outbounds":[%s,%s,{"type":"direct","tag":"direct"},{"type":"direct","tag":"unrelated"},{"type":"selector","tag":"fc-vpnA","outbounds":["%s"],"default":"vpnA"},{"type":"selector","tag":"fc-unrelated","outbounds":["unrelated","vpnA","direct"],"default":"vpnA"}]}`, a, b, strings.Join(chain, `","`))
				if _, err := d.eng.Apply([]byte(raw)); err != nil {
					t.Fatal(err)
				}
			}
			good := func(id string) string { return fmt.Sprintf(`{"type":"direct","tag":%q}`, id) }
			bad := func(id string) string {
				return fmt.Sprintf(`{"type":"socks","tag":%q,"server":"127.0.0.1","server_port":%d}`, id, freeTCPPort(t))
			}
			installOutbounds(good("vpnA"), good("vpnB"))
			selected := func(tag string) string {
				t.Helper()
				out, _, ok := d.eng.Outbound(tag)
				if sel, isSelector := out.(adapter.OutboundGroup); ok && isSelector {
					return sel.Selected("tcp").Tag()
				}
				t.Fatalf("missing selector %s", tag)
				return ""
			}

			var vpnADead atomic.Bool
			var dnsSuccess atomic.Int32
			dnsAddr := startTestUDPResolver(t, func(w dns.ResponseWriter, r *dns.Msg) {
				out, _, _ := d.eng.Outbound("fc-vpnA")
				active := out.(adapter.OutboundGroup).Selected("tcp").Tag()
				resp := new(dns.Msg).SetReply(r)
				if vpnADead.Load() && active != "vpnB" {
					resp.Rcode = dns.RcodeServerFailure
				} else {
					dnsSuccess.Add(1)
					resp.Answer = []dns.RR{&dns.A{
						Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: tt.ttl},
						A:   net.IPv4(127, 0, 0, 1),
					}}
				}
				_ = w.WriteMsg(resp)
			})
			// The UDP fixture models reachability via the selected VPN; production
			// validates that a configured connection route uses encrypted DNS.
			d.cfg.DNS = model.DNS{
				Listen: "127.0.0.1:0", Upstreams: []string{"udp://" + dnsAddr},
				Route: "connection", Connection: "vpnA", Failure: failure,
			}
			if tt.manualFeed {
				d.cfg.DNS.Connection = "feed"
			}
			if tt.restartDNS {
				if err := d.startDNS(0); err != nil {
					t.Fatal(err)
				}
			} else {
				// The strict fixture simulates VPN transport at the local upstream;
				// no DNS fallback is configured on this server.
				host, port := splitHostPort(t, dnsAddr)
				d.dns = dnsfront.New(dnsfront.Config{
					Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: host, Port: port}},
				})
			}
			t.Cleanup(func() { d.closeDNSLocked() })
			probe := func(now time.Time) map[string]probeResult {
				results := d.probeAll(t.Context(), ids, d.cfg.Failover, d.failover.probeGenerationLocked())
				d.mu.Lock()
				if now.IsZero() {
					now = time.Now()
				}
				d.commitProbeResultsLocked(results, "", now)
				d.mu.Unlock()
				return results
			}
			if results := probe(time.Now()); results["vpnA"].err != nil || results["vpnB"].err != nil {
				t.Fatalf("initial protected DNS/HTTP cycle failed: vpnA=%v vpnB=%v", results["vpnA"].err, results["vpnB"].err)
			}
			if tt.restartDNS {
				old := d.dns
				d.closeDNSLocked()
				if err := d.startDNS(0); err != nil || d.dns == old {
					t.Fatalf("same-policy DNS restart failed: %v", err)
				}
			}
			vpnADead.Store(true)
			b := good("vpnB")
			if tt.allDead {
				b = bad("vpnB")
			}
			installOutbounds(bad("vpnA"), b)
			now := time.Now()
			firstAt := now
			if tt.expire {
				firstAt = time.Time{} // the strict expiry case commits with the receipt clock
			}
			first := probe(firstAt)
			if got := selected("fc-vpnA"); got != "vpnA" {
				t.Fatalf("switched before down_after to %q", got)
			}
			threshold, followup := now.Add(4*time.Second), now.Add(5*time.Second)
			if tt.expire {
				if first["vpnA"].unknown || first["vpnA"].err == nil || first["vpnB"].err != nil {
					t.Fatalf("expected a real failure with a still-valid answer: %+v", first)
				}
				downAt := d.failover.healthLocked("vpnA").since.Add(time.Duration(d.cfg.Failover.DownAfter) * time.Second)
				time.Sleep(time.Duration(tt.ttl) * time.Second)
				probe(time.Time{})
				if got := selected("fc-vpnA"); got != "vpnA" {
					t.Fatalf("expired DNS triggered an early switch before down_after: %q", got)
				}
				time.Sleep(time.Until(downAt.Add(25 * time.Millisecond)))
				threshold, followup = time.Time{}, time.Time{}
			}
			results := probe(threshold)
			if tt.manualFeed && results["unrelated"].recovery != recoveryNone {
				t.Fatal("recovery probed a member outside the manual order")
			}
			wantUnrelated := "vpnA"
			if !tt.expire && tt.ttl > 0 && !tt.restartDNS {
				wantUnrelated = "unrelated" // ordinary fresh evidence still applies to all chains
			}
			if got := selected("fc-unrelated"); got != wantUnrelated {
				t.Errorf("unrelated shared chain selected %q, want %q", got, wantUnrelated)
			}
			if wantUnrelated == "vpnA" {
				for _, id := range ids {
					if !d.failover.healthLocked(id).unknown {
						t.Errorf("stale cycle reported confirmed general health for %s", id)
					}
				}
			}
			if tt.allDead || tt.routerBackup {
				if got := selected("fc-vpnA"); got != "vpnA" {
					t.Fatalf("cycle with no eligible VPN backup switched to %q: %+v", got, results)
				}
				return
			}
			if got := selected("fc-vpnA"); got != "vpnB" {
				t.Fatalf("failover deadlocked on %q instead of switching to vpnB: %+v", got, results)
			}
			before := dnsSuccess.Load()
			if results := probe(followup); results["vpnB"].err != nil || dnsSuccess.Load() <= before {
				t.Fatalf("protected DNS did not recover after selecting vpnB: %+v", results)
			}
		})
	}
}
