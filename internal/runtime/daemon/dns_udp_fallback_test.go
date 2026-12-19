package daemon

import (
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// Plain fallback rejects loopback; bind the fixture to one local unicast
// address without sending test traffic to a remote resolver.
func startLocalUDPFallback(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil || !prefix.Addr().IsGlobalUnicast() || !prefix.Addr().Is4() {
			continue
		}
		pc, err := net.ListenPacket("udp4", net.JoinHostPort(prefix.Addr().String(), "0"))
		if err != nil {
			continue
		}
		started := make(chan struct{})
		s := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { close(started) }}
		done := make(chan error, 1)
		go func() { done <- s.ActivateAndServe() }()
		select {
		case <-started:
			t.Cleanup(func() { _ = s.Shutdown() })
			return pc.LocalAddr().String()
		case err := <-done:
			_ = pc.Close()
			t.Fatal(err)
		}
	}
	t.Skip("no local unicast IPv4 address for the opt-in UDP resolver fixture")
	return ""
}

func udpFallbackTestConfig(t *testing.T, upstream, fallback string) *model.Config {
	t.Helper()
	cfg := quietConfig(t)
	cfg.Connections = []model.Connection{{
		ID: "vpn", Type: model.ConnSingBox, Fallback: model.TargetDirect,
		Outbound: map[string]any{"type": "http", "server": "127.0.0.1", "server_port": 1},
	}}
	cfg.DNS.Route, cfg.DNS.Connection, cfg.DNS.Failure = "connection", "vpn", "direct"
	cfg.DNS.Upstreams = []string{upstream}
	cfg.DNS.UDPFallback = fallback
	return cfg
}

func udpFallbackTestQuery(t *testing.T, addr, name string) int {
	t.Helper()
	q := new(dns.Msg).SetQuestion(name, dns.TypeA)
	r, _, err := (&dns.Client{Timeout: 3 * time.Second}).ExchangeContext(t.Context(), q, addr)
	if err != nil {
		t.Fatal(err)
	}
	return r.Rcode
}

func udpFallbackTestAudit(d *Daemon) []journal.Entry {
	var entries []journal.Entry
	for _, entry := range d.Journal(journal.Audit).Find(journal.Query{Limit: 50}, nil).Entries {
		if entry.Actor == "dns" {
			entries = append(entries, entry)
		}
	}
	return entries
}

func TestUDPFallbackLiveRouteAndAudit(t *testing.T) {
	var udpHits, encryptedHits atomic.Int32
	var udpUp, encryptedUp atomic.Bool
	fallback := startLocalUDPFallback(t, func(w dns.ResponseWriter, q *dns.Msg) {
		udpHits.Add(1)
		r := new(dns.Msg).SetReply(q)
		if !udpUp.Load() {
			// A mismatched response is a failed attempt, not a DNS answer.
			r.Question[0].Name = "unrelated.example."
		}
		_ = w.WriteMsg(r)
	})
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encryptedHits.Add(1)
		if !encryptedUp.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		wire, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil {
			t.Error(err)
			return
		}
		answer, _ := new(dns.Msg).SetReply(q).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(answer)
	}))
	defer upstream.Close()
	d := newMemoryDaemon(t, "", &watchdogRunner{})
	d.cfg = udpFallbackTestConfig(t, upstream.URL+"/dns-query", fallback)
	// The selected Direct member must not bypass the explicit encrypted retry.
	if _, err := d.eng.Apply([]byte(`{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"failover-vpn","outbounds":["direct"]}]}`)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.eng.Close() })
	c := d.dnsListenerConfig()
	c.TLSRoots = x509.NewCertPool()
	c.TLSRoots.AddCert(upstream.Certificate())
	s := dnsfront.New(c)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	d.dnsAdmission.Resume()

	const name = "private-query.example."
	for range 2 {
		if rcode := udpFallbackTestQuery(t, s.Addr(), name); rcode != dns.RcodeServerFailure {
			t.Fatalf("invalid UDP reply gave rcode %d, want SERVFAIL", rcode)
		}
	}
	info := d.DNSInfo()
	events := udpFallbackTestAudit(d)
	if udpHits.Load() != 2 || info.Route != "" || info.Fallbacks != 0 || len(events) != 1 || events[0].Result != "warn" {
		t.Fatalf("failed attempts: UDP hits=%d info=%+v events=%+v", udpHits.Load(), info, events)
	}
	if text := events[0].Action + events[0].Target + events[0].Details; strings.Contains(text, name) || strings.Contains(text, fallback) {
		t.Fatalf("audit exposed query or endpoint: %+v", events[0])
	}

	udpUp.Store(true)
	if rcode := udpFallbackTestQuery(t, s.Addr(), name); rcode != dns.RcodeSuccess {
		t.Fatalf("UDP fallback rcode = %d, want NOERROR", rcode)
	}
	if info := d.DNSInfo(); info.Route != "udp-fallback" || info.Fallbacks != 1 {
		t.Fatalf("successful plaintext fallback: %+v", info)
	}
	encryptedUp.Store(true)
	if rcode := udpFallbackTestQuery(t, s.Addr(), name); rcode != dns.RcodeSuccess {
		t.Fatalf("direct encrypted recovery rcode = %d, want NOERROR", rcode)
	}
	if info := d.DNSInfo(); info.Route != "direct-fallback" || info.Fallbacks != 2 {
		t.Fatalf("encrypted recovery: %+v", info)
	}
	events = udpFallbackTestAudit(d)
	if udpHits.Load() != 3 || encryptedHits.Load() != 4 || len(events) != 2 || events[0].Result != "ok" {
		t.Fatalf("recovery: UDP hits=%d encrypted hits=%d events=%+v", udpHits.Load(), encryptedHits.Load(), events)
	}
}

func TestUDPFallbackAppliedOnlyAndDraftIsolated(t *testing.T) {
	var udpHits, directTLSHits atomic.Int32
	udpNames := make(chan string, 8)
	fallback := startLocalUDPFallback(t, func(w dns.ResponseWriter, q *dns.Msg) {
		udpHits.Add(1)
		select {
		case udpNames <- q.Question[0].Name:
		default:
		}
		_ = w.WriteMsg(new(dns.Msg).SetReply(q))
	})
	// Reserve the endpoint but close every connection before TLS negotiation.
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			directTLSHits.Add(1)
			_ = conn.Close()
		}
	}()
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &watchdogRunner{})
	t.Cleanup(d.shutdown)
	cfg := udpFallbackTestConfig(t, "tls://"+upstream.Addr().String(), "")
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Groups = []model.Group{
		{Name: "Service", Target: "vpn", Entries: []string{"service.example"}},
		{Name: "Block", Target: model.TargetBlock, Entries: []string{"blocked.example"}},
	}
	apply := func(cfg *model.Config) {
		t.Helper()
		if err := d.Apply(t.Context(), cfg); err != nil {
			t.Fatal(err)
		}
	}
	query := func(want int) {
		t.Helper()
		if got := udpFallbackTestQuery(t, d.dns.Addr(), "client.example."); got != want {
			t.Fatalf("live query rcode = %d, want %d", got, want)
		}
	}
	apply(cfg)
	activeAddr := netip.MustParseAddrPort(d.dns.Addr())
	localAddr := netip.MustParseAddrPort(fallback).Addr()
	self := cfg.Clone()
	self.DNS.Listen = "127.0.0.1:0"
	self.DNS.UDPFallback = netip.AddrPortFrom(localAddr, activeAddr.Port()).String()
	check, err := d.CheckDNS(t.Context(), self)
	if err != nil || check.RCode != dns.RcodeServerFailure || check.Route != "" || directTLSHits.Load() != 1 {
		t.Fatalf("check targeting the active wildcard listener = %+v, %v; TLS hits=%d", check, err, directTLSHits.Load())
	}

	draft := cfg.Clone()
	draft.DNS.UDPFallback = fallback
	query(dns.RcodeServerFailure)
	before := d.DNSInfo()
	check, err = d.CheckDNS(t.Context(), draft)
	if err != nil || check.RCode != dns.RcodeSuccess || check.Route != "udp-fallback" {
		t.Fatalf("draft check = %+v, %v", check, err)
	}
	assertName := func(want string) {
		t.Helper()
		select {
		case name := <-udpNames:
			if name != want {
				t.Fatalf("plaintext question = %q, want %q", name, want)
			}
		default:
			t.Fatalf("no plaintext question %q", want)
		}
	}
	assertName("example.com.")
	if after := d.DNSInfo(); after != before || len(udpFallbackTestAudit(d)) != 0 {
		t.Fatalf("draft contaminated live DNS: before=%+v after=%+v events=%+v", before, after, udpFallbackTestAudit(d))
	}

	apply(draft)
	if rcode := udpFallbackTestQuery(t, d.dns.Addr(), "blocked.example."); rcode != dns.RcodeSuccess || udpHits.Load() != 1 || d.DNSInfo().Blocked != 1 {
		t.Fatalf("blocked query rcode=%d, UDP hits=%d, status=%+v", rcode, udpHits.Load(), d.DNSInfo())
	}
	query(dns.RcodeSuccess)
	assertName("client.example.")
	for _, preview := range []bool{false, true} {
		if _, err := d.RefreshDomains(t.Context(), []string{"service.example"}, preview); err != nil {
			t.Fatal(err)
		}
	}
	if udpHits.Load() != 2 {
		t.Fatalf("plaintext escaped approved callers: UDP hits=%d", udpHits.Load())
	}

	retired := d.dnsListenerConfig()
	disabled := draft.Clone()
	disabled.DNS.UDPFallback = ""
	apply(disabled)
	query(dns.RcodeServerFailure)
	if info := d.DNSInfo(); info.Route == "udp-fallback" || info.Fallbacks != 1 || udpHits.Load() != 2 {
		t.Fatalf("disabled policy retained UDP state: %+v, UDP hits=%d", info, udpHits.Load())
	}
	// Protected raw resolution does not join the listener's socket handlers;
	// completing its route callback late cannot reinstate old telemetry.
	before = d.DNSInfo()
	retired.OnRoute("connection:vpn")
	if after := d.DNSInfo(); after != before {
		t.Fatalf("retired resolver updated DNS status: before=%+v after=%+v", before, after)
	}

	// Hold the draft in its direct encrypted leg while another Apply retires
	// the captured policy. The obsolete probe may fail, but cannot send UDP.
	blocker, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	blockingDraft := disabled.Clone()
	blockingDraft.DNS.UDPFallback = fallback
	blockingDraft.DNS.Upstreams = []string{"tls://" + blocker.Addr().String()}
	type result struct {
		check DNSCheck
		err   error
	}
	done := make(chan result, 1)
	go func() {
		check, err := d.CheckDNS(t.Context(), blockingDraft)
		done <- result{check, err}
	}()
	if err := blocker.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := blocker.Accept()
	if err != nil {
		t.Fatalf("waiting for direct encrypted draft query: %v", err)
	}
	defer conn.Close()
	next := disabled.Clone()
	next.DNS.FirefoxCanary = !next.DNS.FirefoxCanary
	apply(next)
	_ = conn.Close()
	select {
	case got := <-done:
		if got.err != nil || got.check.RCode != dns.RcodeServerFailure || got.check.Route != "" || udpHits.Load() != 2 {
			t.Fatalf("retired draft check = %+v, %v; UDP hits=%d", got.check, got.err, udpHits.Load())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("retired draft check did not stop")
	}

	enabled := next.Clone()
	enabled.DNS.UDPFallback = fallback
	apply(enabled)
	query(dns.RcodeSuccess)
	if info, events := d.DNSInfo(), udpFallbackTestAudit(d); info.Route != "udp-fallback" || info.Fallbacks != 2 || len(events) != 2 {
		t.Fatalf("re-enabled policy: status=%+v, events=%+v", info, events)
	}
}
