package daemon

import (
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Plain fallback rejects loopback; bind the fixture to one local unicast
// address without sending test traffic to a remote resolver.
func startLocalUDPFallback(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	require.NoError(t, err)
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
			require.FailNowf(t, "DNS server exited before start", "%v", err)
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
	require.NoError(t, err)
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
		if !assert.NoError(t, q.Unpack(wire)) {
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
	_, err := d.eng.Apply([]byte(`{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"failover-vpn","outbounds":["direct"]}]}`))
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.eng.Close() })
	c := d.dnsListenerConfig()
	c.TLSRoots = x509.NewCertPool()
	c.TLSRoots.AddCert(upstream.Certificate())
	s := dnsfront.New(c)
	require.NoError(t, s.Start())
	t.Cleanup(func() { _ = s.Close() })
	d.dnsAdmission.Resume()

	const name = "private-query.example."
	for range 2 {
		require.Equal(t, dns.RcodeServerFailure, udpFallbackTestQuery(t, s.Addr(), name), "invalid UDP reply gave unexpected rcode")
	}
	info := d.DNSInfo()
	events := udpFallbackTestAudit(d)
	require.Equal(t, int32(2), udpHits.Load(), "failed attempts: info=%+v events=%+v", info, events)
	require.Empty(t, info.Route, "failed attempts: info=%+v events=%+v", info, events)
	require.Equal(t, uint64(0), info.Fallbacks, "failed attempts: info=%+v events=%+v", info, events)
	require.Len(t, events, 1, "failed attempts: info=%+v events=%+v", info, events)
	require.Equal(t, "warn", events[0].Result, "failed attempts: info=%+v events=%+v", info, events)
	text := events[0].Action + events[0].Target + events[0].Details
	require.NotContains(t, text, name, "audit exposed query or endpoint: %+v", events[0])
	require.NotContains(t, text, fallback, "audit exposed query or endpoint: %+v", events[0])

	udpUp.Store(true)
	require.Equal(t, dns.RcodeSuccess, udpFallbackTestQuery(t, s.Addr(), name), "UDP fallback rcode")
	info = d.DNSInfo()
	require.Equal(t, "udp-fallback", info.Route, "successful plaintext fallback: %+v", info)
	require.Equal(t, uint64(1), info.Fallbacks, "successful plaintext fallback: %+v", info)
	encryptedUp.Store(true)
	require.Equal(t, dns.RcodeSuccess, udpFallbackTestQuery(t, s.Addr(), name), "direct encrypted recovery rcode")
	info = d.DNSInfo()
	require.Equal(t, "direct-fallback", info.Route, "encrypted recovery: %+v", info)
	require.Equal(t, uint64(2), info.Fallbacks, "encrypted recovery: %+v", info)
	events = udpFallbackTestAudit(d)
	require.Equal(t, int32(3), udpHits.Load(), "recovery: encrypted hits=%d events=%+v", encryptedHits.Load(), events)
	require.Equal(t, int32(4), encryptedHits.Load(), "recovery: UDP hits=%d events=%+v", udpHits.Load(), events)
	require.Len(t, events, 2, "recovery: events=%+v", events)
	require.Equal(t, "ok", events[0].Result, "recovery: events=%+v", events)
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
	require.NoError(t, err)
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
		require.NoError(t, d.Apply(t.Context(), cfg))
	}
	query := func(want int) {
		t.Helper()
		require.Equal(t, want, udpFallbackTestQuery(t, d.dns.Addr(), "client.example."), "live query rcode")
	}
	apply(cfg)
	activeAddr := netip.MustParseAddrPort(d.dns.Addr())
	localAddr := netip.MustParseAddrPort(fallback).Addr()
	self := cfg.Clone()
	self.DNS.Listen = "127.0.0.1:0"
	self.DNS.UDPFallback = netip.AddrPortFrom(localAddr, activeAddr.Port()).String()
	check, err := d.CheckDNS(t.Context(), self)
	require.NoError(t, err, "check targeting the active wildcard listener = %+v; TLS hits=%d", check, directTLSHits.Load())
	require.Equal(t, dns.RcodeServerFailure, check.RCode, "check targeting the active wildcard listener = %+v; TLS hits=%d", check, directTLSHits.Load())
	require.Empty(t, check.Route, "check targeting the active wildcard listener = %+v; TLS hits=%d", check, directTLSHits.Load())
	require.Equal(t, int32(1), directTLSHits.Load(), "check targeting the active wildcard listener = %+v", check)

	draft := cfg.Clone()
	draft.DNS.UDPFallback = fallback
	query(dns.RcodeServerFailure)
	before := d.DNSInfo()
	check, err = d.CheckDNS(t.Context(), draft)
	require.NoError(t, err, "draft check = %+v", check)
	require.Equal(t, dns.RcodeSuccess, check.RCode, "draft check = %+v", check)
	require.Equal(t, "udp-fallback", check.Route, "draft check = %+v", check)
	assertName := func(want string) {
		t.Helper()
		select {
		case name := <-udpNames:
			require.Equal(t, want, name, "plaintext question")
		default:
			require.FailNowf(t, "no plaintext question", "%q", want)
		}
	}
	assertName("example.com.")
	require.Equal(t, before, d.DNSInfo(), "draft contaminated live DNS: events=%+v", udpFallbackTestAudit(d))
	require.Empty(t, udpFallbackTestAudit(d), "draft contaminated live DNS")

	apply(draft)
	require.Equal(t, dns.RcodeSuccess, udpFallbackTestQuery(t, d.dns.Addr(), "blocked.example."), "blocked query: UDP hits=%d, status=%+v", udpHits.Load(), d.DNSInfo())
	require.Equal(t, int32(1), udpHits.Load(), "blocked query: status=%+v", d.DNSInfo())
	require.Equal(t, uint64(1), d.DNSInfo().Blocked, "blocked query: status=%+v", d.DNSInfo())
	query(dns.RcodeSuccess)
	assertName("client.example.")
	for _, preview := range []bool{false, true} {
		_, err := d.RefreshDomains(t.Context(), []string{"service.example"}, preview)
		require.NoError(t, err)
	}
	require.Equal(t, int32(2), udpHits.Load(), "plaintext escaped approved callers")

	retired := d.dnsListenerConfig()
	disabled := draft.Clone()
	disabled.DNS.UDPFallback = ""
	apply(disabled)
	query(dns.RcodeServerFailure)
	info := d.DNSInfo()
	require.NotEqual(t, "udp-fallback", info.Route, "disabled policy retained UDP state: %+v, UDP hits=%d", info, udpHits.Load())
	require.Equal(t, uint64(1), info.Fallbacks, "disabled policy retained UDP state: %+v, UDP hits=%d", info, udpHits.Load())
	require.Equal(t, int32(2), udpHits.Load(), "disabled policy retained UDP state: %+v", info)
	// Protected raw resolution does not join the listener's socket handlers;
	// completing its route callback late cannot reinstate old telemetry.
	before = d.DNSInfo()
	retired.OnRoute("connection:vpn")
	require.Equal(t, before, d.DNSInfo(), "retired resolver updated DNS status")

	// Hold the draft in its direct encrypted leg while another Apply retires
	// the captured policy. The obsolete probe may fail, but cannot send UDP.
	blocker, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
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
	require.NoError(t, blocker.(*net.TCPListener).SetDeadline(time.Now().Add(3*time.Second)))
	conn, err := blocker.Accept()
	require.NoError(t, err, "waiting for direct encrypted draft query")
	defer conn.Close()
	next := disabled.Clone()
	next.DNS.FirefoxCanary = !next.DNS.FirefoxCanary
	apply(next)
	_ = conn.Close()
	select {
	case got := <-done:
		require.NoError(t, got.err, "retired draft check = %+v; UDP hits=%d", got.check, udpHits.Load())
		require.Equal(t, dns.RcodeServerFailure, got.check.RCode, "retired draft check = %+v; UDP hits=%d", got.check, udpHits.Load())
		require.Empty(t, got.check.Route, "retired draft check = %+v; UDP hits=%d", got.check, udpHits.Load())
		require.Equal(t, int32(2), udpHits.Load(), "retired draft check = %+v", got.check)
	case <-time.After(3 * time.Second):
		require.FailNow(t, "retired draft check did not stop")
	}

	enabled := next.Clone()
	enabled.DNS.UDPFallback = fallback
	apply(enabled)
	query(dns.RcodeSuccess)
	info, events := d.DNSInfo(), udpFallbackTestAudit(d)
	require.Equal(t, "udp-fallback", info.Route, "re-enabled policy: status=%+v, events=%+v", info, events)
	require.Equal(t, uint64(2), info.Fallbacks, "re-enabled policy: status=%+v, events=%+v", info, events)
	require.Len(t, events, 2, "re-enabled policy: status=%+v, events=%+v", info, events)
}
