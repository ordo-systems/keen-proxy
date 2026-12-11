package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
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
	cfg := &model.Config{
		Connections: []model.Connection{{ID: "direct", Name: "Direct", Type: model.ConnLink, Link: "socks5://127.0.0.1:1"}},
	}
	d := &Daemon{}
	if _, err := d.eng.Apply([]byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"direct"}]}`)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.eng.Close() })
	d.live.Store(cfg)
	return d
}
