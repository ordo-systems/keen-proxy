package dnsfront

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// fakeUpstream serves the specified A record over UDP and TCP.
func fakeUpstream(t *testing.T, ip string) model.Upstream {
	t.Helper()
	return upstreamWithAnswer(t, func(name string) []dns.RR {
		return []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP(ip)}}
	})
}

// deadUpstream returns an address with no listener.
func deadUpstream(t *testing.T) model.Upstream {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	return model.Upstream{Kind: model.UpstreamUDP, Host: "127.0.0.1", Port: uint16(port)}
}

func startServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	cfg.Listen = "127.0.0.1:0"
	if cfg.Timeout == 0 {
		cfg.Timeout = 300 * time.Millisecond
	}
	s := New(cfg)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func query(t *testing.T, addr, network, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	c := &dns.Client{Net: network, Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("%s %s: %v", network, name, err)
	}
	return resp
}

func firstA(m *dns.Msg) string {
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String()
		}
	}
	return ""
}

func TestStartAllowsImmediateCloseAndRebind(t *testing.T) {
	// Keep Start and Close on one scheduler P so the serving goroutines
	// cannot race ahead and hide a missing startup barrier.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	s := New(Config{Listen: "127.0.0.1:0"})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	addr := s.Addr()
	if err := s.Close(); err != nil {
		t.Fatalf("close right after start: %v", err)
	}
	replacement := New(Config{Listen: addr})
	if err := replacement.Start(); err != nil {
		t.Fatalf("rebind both transports on %s: %v", addr, err)
	}
	if err := replacement.Close(); err != nil {
		t.Fatalf("close rebound listener: %v", err)
	}
}

func TestIPv4OnlyWildcardServesBothTransportsWithoutIPv6(t *testing.T) {
	s := New(Config{Listen: "0.0.0.0:0", IPv4Only: true,
		Upstreams: []model.Upstream{fakeUpstream(t, "192.0.2.53")}})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	_, port, err := net.SplitHostPort(s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"udp", "tcp"} {
		if got := firstA(query(t, net.JoinHostPort("127.0.0.1", port), network+"4", "example.test", dns.TypeA)); got != "192.0.2.53" {
			t.Fatalf("%s IPv4 answer = %q", network, got)
		}
		msg := new(dns.Msg)
		msg.SetQuestion("example.test.", dns.TypeA)
		client := &dns.Client{Net: network + "6", Timeout: 300 * time.Millisecond}
		if _, _, err := client.Exchange(msg, net.JoinHostPort("::1", port)); err == nil {
			t.Fatalf("%s unexpectedly answered over IPv6", network)
		}
	}
}

func TestSelectResolver(t *testing.T) {
	ordinary := fakeUpstream(t, "192.0.2.1")
	scoped := fakeUpstream(t, "192.0.2.2")
	selected := New(Config{Upstreams: []model.Upstream{scoped}})
	failing := New(Config{
		Upstreams: []model.Upstream{scoped},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, io.ErrUnexpectedEOF
		},
	})
	t.Cleanup(selected.CloseIdle)
	t.Cleanup(failing.CloseIdle)
	var ordinaryDials atomic.Int32
	s := startServer(t, Config{
		Upstreams: []model.Upstream{ordinary},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			ordinaryDials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		SelectResolver: func(name string) *Server {
			switch name {
			case "scoped.example.":
				return selected
			case "unavailable.example.":
				return failing
			default:
				return nil
			}
		},
	})
	for _, network := range []string{"udp", "tcp"} {
		if got := firstA(query(t, s.Addr(), network, "scoped.example", dns.TypeA)); got != "192.0.2.2" {
			t.Errorf("%s scoped answer = %q", network, got)
		}
		if got := query(t, s.Addr(), network, "unavailable.example", dns.TypeA); got.Rcode != dns.RcodeServerFailure || len(got.Answer) != 0 {
			t.Errorf("%s selected failure must not use the ordinary upstream: %v", network, got)
		}
		if got := firstA(query(t, s.Addr(), network, "ordinary.example", dns.TypeA)); got != "192.0.2.1" {
			t.Errorf("%s ordinary answer = %q", network, got)
		}
	}
	req := new(dns.Msg).SetQuestion("scoped.example.", dns.TypeA)
	resp, _ := s.ResolveRaw(context.Background(), req)
	if got := firstA(resp); got != "192.0.2.1" {
		t.Errorf("background raw answer = %q", got)
	}
	if got := ordinaryDials.Load(); got != 3 {
		t.Errorf("ordinary upstream got %d dials, want only two ordinary requests and one raw request", got)
	}
}

func TestFailoverUDPAndTCP(t *testing.T) {
	s := startServer(t, Config{Upstreams: []model.Upstream{deadUpstream(t), fakeUpstream(t, "1.2.3.4")}})
	for _, network := range []string{"udp", "tcp"} {
		if got := firstA(query(t, s.Addr(), network, "example.com", dns.TypeA)); got != "1.2.3.4" {
			t.Errorf("%s: response %q, want 1.2.3.4 from the second upstream", network, got)
		}
	}
	if s.ups[0].available(time.Now()) {
		t.Error("failed upstream must be quarantined")
	}
}

func TestFallbackWhenAllUpstreamsDown(t *testing.T) {
	fb := fakeUpstream(t, "5.6.7.8")
	s := startServer(t, Config{Upstreams: []model.Upstream{deadUpstream(t)}, Fallback: fb.Addr()})
	if got := firstA(query(t, s.Addr(), "udp", "example.com", dns.TypeA)); got != "5.6.7.8" {
		t.Errorf("response %q, want system resolver 5.6.7.8", got)
	}
}

func TestLegacyFallbackLogsOnlyFailureReason(t *testing.T) {
	for _, reason := range []string{"canceled", "timeout", "transport"} {
		t.Run(reason, func(t *testing.T) {
			var logs bytes.Buffer
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			dials := 0
			timeout := time.Minute
			if reason == "timeout" {
				timeout = 20 * time.Millisecond
			}
			s := New(Config{
				Fallback: "[fd00::53]:5353",
				Log:      slog.New(slog.NewTextHandler(&logs, nil)),
				Timeout:  timeout,
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					dials++
					if network != "udp" || address != "[fd00::53]:5353" {
						t.Errorf("unexpected fallback target %s %s", network, address)
					}
					switch reason {
					case "canceled":
						cancel()
						<-ctx.Done()
					case "timeout":
						<-ctx.Done()
					}
					return nil, errors.New("PRIVATE_TOKEN\nunexpected log entry")
				},
			})
			defer s.CloseIdle()
			resp, _ := s.ResolveRaw(ctx, new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
			if resp.Rcode != dns.RcodeServerFailure || dials != 1 {
				t.Fatalf("response code = %d, fallback dials = %d", resp.Rcode, dials)
			}
			got := logs.String()
			if !strings.Contains(got, "reason="+reason) || strings.Contains(got, "PRIVATE_TOKEN") ||
				strings.Contains(got, "fd00::53") || strings.Count(got, "\n") != 1 {
				t.Fatalf("unexpected fallback log: %q", got)
			}
		})
	}
}

func TestSystemFallbackDisabledForExplicitRoutes(t *testing.T) {
	for _, route := range []string{"direct", "connection:tunnel"} {
		t.Run(route, func(t *testing.T) {
			s := New(Config{
				Route:    route,
				Fallback: "192.168.10.53:53",
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					t.Error("explicit DNS route attempted legacy fallback")
					return nil, io.ErrUnexpectedEOF
				},
			})
			defer s.CloseIdle()
			resp, _ := s.ResolveRaw(context.Background(), new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
			if resp.Rcode != dns.RcodeServerFailure {
				t.Errorf("response code = %d, want SERVFAIL", resp.Rcode)
			}
		})
	}
}

func TestSystemFallbackNeverUsesDoH(t *testing.T) {
	dials := 0
	s := New(Config{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials++
			return nil, io.ErrUnexpectedEOF
		},
	})
	defer s.CloseIdle()
	// ParseDNSFallback yields UDP only; a DoH value must still fail closed.
	s.fallback = model.Upstream{Kind: model.UpstreamHTTPS, Host: "198.51.100.53", Port: 443, Path: "/dns-query"}
	resp, _ := s.ResolveRaw(context.Background(), new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
	if resp.Rcode != dns.RcodeServerFailure || dials != 0 {
		t.Fatalf("response code = %d, fallback dials = %d; want SERVFAIL without dialing", resp.Rcode, dials)
	}
}

func TestServfailWhenNothingAnswers(t *testing.T) {
	s := startServer(t, Config{Upstreams: []model.Upstream{deadUpstream(t)}})
	if rc := query(t, s.Addr(), "udp", "example.com", dns.TypeA).Rcode; rc != dns.RcodeServerFailure {
		t.Errorf("rcode = %s, want SERVFAIL", dns.RcodeToString[rc])
	}
	if !s.ups[0].available(time.Now()) {
		t.Error("quarantine resets after total failure to allow retries")
	}
}

func TestBlockedAndAAAA(t *testing.T) {
	s := startServer(t, Config{
		Upstreams: []model.Upstream{fakeUpstream(t, "1.2.3.4")},
		Blocked:   func(n string) bool { return strings.HasSuffix(n, "ads.example.com.") },
		DropAAAA:  true,
	})
	if got := firstA(query(t, s.Addr(), "udp", "x.ads.example.com", dns.TypeA)); got != "0.0.0.0" {
		t.Errorf("blocked domain: %q, want 0.0.0.0", got)
	}
	if m := query(t, s.Addr(), "udp", "example.com", dns.TypeAAAA); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("AAAA must be an empty NOERROR, got %v", m)
	}
}

func TestDoH(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := new(dns.Msg)
		if r.Method != http.MethodPost || req.Unpack(body) != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		m := new(dns.Msg)
		m.SetReply(req)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("9.9.9.9")}}
		out, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	var p uint16
	for _, c := range port {
		p = p*10 + uint16(c-'0')
	}
	s := New(Config{Upstreams: []model.Upstream{{Kind: model.UpstreamHTTPS, Host: host, Port: p, Path: "/dns-query"}}, TLSRoots: roots, Timeout: time.Second})
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	if got := firstA(s.Resolve(context.Background(), req)); got != "9.9.9.9" {
		t.Errorf("DoH: %q, want 9.9.9.9", got)
	}
}
