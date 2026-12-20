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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
	require.NoError(t, err)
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
	require.NoError(t, s.Start())
	t.Cleanup(func() { s.Close() })
	return s
}

func query(t *testing.T, addr, network, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	c := &dns.Client{Net: network, Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, addr)
	require.NoError(t, err, "%s %s", network, name)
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
	require.NoError(t, s.Start())
	addr := s.Addr()
	require.NoError(t, s.Close(), "close right after start")
	replacement := New(Config{Listen: addr})
	require.NoError(t, replacement.Start(), "rebind both transports on %s", addr)
	require.NoError(t, replacement.Close(), "close rebound listener")
}

func TestIPv4OnlyWildcardServesBothTransportsWithoutIPv6(t *testing.T) {
	s := New(Config{Listen: "0.0.0.0:0", IPv4Only: true,
		Upstreams: []model.Upstream{fakeUpstream(t, "192.0.2.53")}})
	require.NoError(t, s.Start())
	t.Cleanup(func() { s.Close() })
	_, port, err := net.SplitHostPort(s.Addr())
	require.NoError(t, err)
	for _, network := range []string{"udp", "tcp"} {
		require.Equal(t, "192.0.2.53", firstA(query(t, net.JoinHostPort("127.0.0.1", port), network+"4", "example.test", dns.TypeA)), "%s IPv4 answer", network)
		msg := new(dns.Msg)
		msg.SetQuestion("example.test.", dns.TypeA)
		client := &dns.Client{Net: network + "6", Timeout: 300 * time.Millisecond}
		_, _, err := client.Exchange(msg, net.JoinHostPort("::1", port))
		require.Error(t, err, "%s unexpectedly answered over IPv6", network)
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
		assert.Equal(t, "192.0.2.2", firstA(query(t, s.Addr(), network, "scoped.example", dns.TypeA)), "%s scoped answer", network)
		got := query(t, s.Addr(), network, "unavailable.example", dns.TypeA)
		assert.Equal(t, dns.RcodeServerFailure, got.Rcode, "%s selected failure must not use the ordinary upstream: %v", network, got)
		assert.Empty(t, got.Answer, "%s selected failure must not use the ordinary upstream: %v", network, got)
		assert.Equal(t, "192.0.2.1", firstA(query(t, s.Addr(), network, "ordinary.example", dns.TypeA)), "%s ordinary answer", network)
	}
	req := new(dns.Msg).SetQuestion("scoped.example.", dns.TypeA)
	resp, _ := s.ResolveRaw(context.Background(), req)
	assert.Equal(t, "192.0.2.1", firstA(resp), "background raw answer")
	assert.Equal(t, int32(3), ordinaryDials.Load(), "want only two ordinary requests and one raw request")
}

func TestFailoverUDPAndTCP(t *testing.T) {
	s := startServer(t, Config{Upstreams: []model.Upstream{deadUpstream(t), fakeUpstream(t, "1.2.3.4")}})
	for _, network := range []string{"udp", "tcp"} {
		assert.Equal(t, "1.2.3.4", firstA(query(t, s.Addr(), network, "example.com", dns.TypeA)), "%s: want 1.2.3.4 from the second upstream", network)
	}
	assert.False(t, s.ups[0].available(time.Now()), "failed upstream must be quarantined")
}

func TestFallbackWhenAllUpstreamsDown(t *testing.T) {
	fb := fakeUpstream(t, "5.6.7.8")
	s := startServer(t, Config{Upstreams: []model.Upstream{deadUpstream(t)}, Fallback: fb.Addr()})
	assert.Equal(t, "5.6.7.8", firstA(query(t, s.Addr(), "udp", "example.com", dns.TypeA)), "want system resolver 5.6.7.8")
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
					assert.Equal(t, "udp", network, "unexpected fallback target %s %s", network, address)
					assert.Equal(t, "[fd00::53]:5353", address, "unexpected fallback target %s %s", network, address)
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
			require.Equal(t, dns.RcodeServerFailure, resp.Rcode)
			require.Equal(t, 1, dials)
			got := logs.String()
			require.Contains(t, got, "reason="+reason, "unexpected fallback log: %q", got)
			require.NotContains(t, got, "PRIVATE_TOKEN", "unexpected fallback log: %q", got)
			require.NotContains(t, got, "fd00::53", "unexpected fallback log: %q", got)
			require.Equal(t, 1, strings.Count(got, "\n"), "unexpected fallback log: %q", got)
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
					assert.Fail(t, "explicit DNS route attempted legacy fallback")
					return nil, io.ErrUnexpectedEOF
				},
			})
			defer s.CloseIdle()
			resp, _ := s.ResolveRaw(context.Background(), new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
			assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "want SERVFAIL")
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
	require.Equal(t, dns.RcodeServerFailure, resp.Rcode, "want SERVFAIL without dialing")
	require.Zero(t, dials, "want SERVFAIL without dialing")
}

func TestServfailWhenNothingAnswers(t *testing.T) {
	s := startServer(t, Config{Upstreams: []model.Upstream{deadUpstream(t)}})
	rc := query(t, s.Addr(), "udp", "example.com", dns.TypeA).Rcode
	assert.Equal(t, dns.RcodeServerFailure, rc, "rcode = %s, want SERVFAIL", dns.RcodeToString[rc])
	assert.True(t, s.ups[0].available(time.Now()), "quarantine resets after total failure to allow retries")
}

func TestBlockedAndAAAA(t *testing.T) {
	s := startServer(t, Config{
		Upstreams: []model.Upstream{fakeUpstream(t, "1.2.3.4")},
		Blocked:   func(n string) bool { return strings.HasSuffix(n, "ads.example.com.") },
		DropAAAA:  true,
	})
	assert.Equal(t, "0.0.0.0", firstA(query(t, s.Addr(), "udp", "x.ads.example.com", dns.TypeA)), "blocked domain")
	m := query(t, s.Addr(), "udp", "example.com", dns.TypeAAAA)
	assert.Equal(t, dns.RcodeSuccess, m.Rcode, "AAAA must be an empty NOERROR, got %v", m)
	assert.Empty(t, m.Answer, "AAAA must be an empty NOERROR, got %v", m)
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
	assert.Equal(t, "9.9.9.9", firstA(s.Resolve(context.Background(), req)), "DoH")
}
