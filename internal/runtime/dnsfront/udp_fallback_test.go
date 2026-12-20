package dnsfront

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

type fallbackTraffic struct {
	mu     sync.Mutex
	events []string
}

func (l *fallbackTraffic) record(event string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
}

func (l *fallbackTraffic) check(t *testing.T, want ...string) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(want) == 0 {
		assert.Empty(t, l.events, "traffic")
	} else {
		assert.Equal(t, want, l.events, "traffic")
	}
	l.events = nil
}

// Each encrypted leg performs an actual TLS exchange with a distinct handler.
// The tunnel dial hook models a tunnel by directing its socket to the first
// listener; the direct leg must reach the configured second listener itself.
func udpFallbackFixture(t *testing.T, traffic *fallbackTraffic, encrypted func(string, *dns.Msg) *dns.Msg, udp func(*dns.Msg) *dns.Msg, inspect ...func(*http.Request, http.ResponseWriter)) Config {
	t.Helper()
	startTLS := func(stage string) *httptest.Server {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(r.Body)
			q := new(dns.Msg)
			if err != nil || q.Unpack(raw) != nil {
				assert.Fail(t, "encrypted resolver did not receive a DNS question")
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			traffic.record(stage)
			resp := encrypted(stage, q)
			if resp == nil {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			wire, err := resp.Pack()
			if !assert.NoError(t, err) {
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			for _, fn := range inspect {
				fn(r, w)
			}
			_, _ = w.Write(wire)
		}))
		t.Cleanup(s.Close)
		return s
	}
	tunnel, direct := startTLS("tunnel"), startTLS("direct")
	_, port, err := net.SplitHostPort(direct.Listener.Addr().String())
	require.NoError(t, err)
	upstream, err := model.ParseUpstream("https://" + net.JoinHostPort(direct.Certificate().DNSNames[0], port) + "/dns-query")
	require.NoError(t, err)
	fallback := startUDPTCPUpstream(t, func(network string, q *dns.Msg) *dns.Msg {
		traffic.record(network)
		return udp(q)
	})
	return Config{
		Upstreams:        []model.Upstream{upstream},
		Bootstrap:        map[string]string{upstream.Host: "127.0.0.1"},
		RequireBootstrap: true,
		TLSRoots:         direct.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		Timeout:          time.Second,
		Route:            "connection:fixture",
		DirectFallback:   true,
		UDPFallback:      netip.AddrPortFrom(netip.MustParseAddr(fallback.Host), fallback.Port),
		OnUDPFallback:    func() { traffic.record("attempt") },
		OnRoute:          func(route string) { traffic.record("route:" + route) },
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, tunnel.Listener.Addr().String())
		},
	}
}

func fallbackQuestion(name string) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name+".test.", dns.TypeA)
	q.Id = 0x1234
	return q
}

func checkFallbackIP(t *testing.T, resp *dns.Msg, want string) {
	t.Helper()
	if assert.NotNil(t, resp, "want A %s", want) &&
		assert.Equal(t, dns.RcodeSuccess, resp.Rcode, "want A %s, got %v", want, resp) &&
		assert.Len(t, resp.Answer, 1, "want A %s, got %v", want, resp) {
		a, ok := resp.Answer[0].(*dns.A)
		if assert.True(t, ok, "want A %s, got %v", want, resp) {
			assert.Equal(t, want, a.A.String(), "want A %s, got %v", want, resp)
		}
	}
}

func TestUDPFallbackSequenceAndRecovery(t *testing.T) {
	traffic := new(fallbackTraffic)
	var recovered atomic.Bool
	cfg := udpFallbackFixture(t, traffic, func(stage string, q *dns.Msg) *dns.Msg {
		if stage == "tunnel" && recovered.Load() {
			return makeAReply(q, "192.0.2.11")
		}
		if stage == "direct" && q.Question[0].Name == "direct.test." {
			return makeAReply(q, "192.0.2.22")
		}
		traffic.record(stage + ":failed")
		return nil
	}, func(q *dns.Msg) *dns.Msg { return makeAReply(q, "192.0.2.33") })
	// A bootstrap entry for the literal UDP address must not remap that address.
	cfg.Bootstrap["127.0.0.1"] = "127.0.0.2"
	s := New(cfg)
	t.Cleanup(s.CloseIdle)

	q := fallbackQuestion("recover")
	resp := s.Resolve(t.Context(), q)
	checkFallbackIP(t, resp, "192.0.2.33")
	assert.Equal(t, q.Id, resp.Id, "UDP answer ID")
	traffic.check(t, "tunnel", "tunnel:failed", "direct", "direct:failed", "attempt", "udp", "route:udp-fallback")

	checkFallbackIP(t, s.Resolve(t.Context(), fallbackQuestion("direct")), "192.0.2.22")
	traffic.check(t, "tunnel", "tunnel:failed", "direct", "route:direct-fallback")

	recovered.Store(true)
	checkFallbackIP(t, s.Resolve(t.Context(), q), "192.0.2.11")
	traffic.check(t, "tunnel", "route:connection:fixture")

	cfg.UDPFallback = netip.AddrPort{}
	off := New(cfg)
	t.Cleanup(off.CloseIdle)
	recovered.Store(false)
	direct := fallbackQuestion("direct")
	checkFallbackIP(t, off.Resolve(t.Context(), direct), "192.0.2.22")
	traffic.check(t, "tunnel", "tunnel:failed", "direct", "route:direct-fallback")
	recovered.Store(true)
	checkFallbackIP(t, off.Resolve(t.Context(), direct), "192.0.2.22")
	traffic.check(t, "direct", "route:direct-fallback")
}

func TestUDPFallbackWaitsForEachEncryptedFailure(t *testing.T) {
	traffic := new(fallbackTraffic)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	started := make(chan string, 3)
	release := make(chan struct{})
	cfg := udpFallbackFixture(t, traffic, func(stage string, _ *dns.Msg) *dns.Msg {
		started <- stage
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil
	}, func(q *dns.Msg) *dns.Msg {
		started <- "udp"
		return makeAReply(q, "192.0.2.33")
	})
	s := New(cfg)
	t.Cleanup(s.CloseIdle)
	result := make(chan *dns.Msg, 1)
	go func() { result <- s.Resolve(ctx, fallbackQuestion("wait")) }()
	for _, stage := range []string{"tunnel", "direct"} {
		select {
		case got := <-started:
			require.Equal(t, stage, got, "first stage")
		case <-ctx.Done():
			require.Failf(t, "timeout", "stage %s never started", stage)
		}
		select {
		case got := <-started:
			require.Failf(t, "stage overlapped", "%s started while %s was still pending", got, stage)
		case <-time.After(25 * time.Millisecond):
		}
		select {
		case release <- struct{}{}:
		case <-ctx.Done():
			require.Failf(t, "timeout", "stage %s not released", stage)
		}
	}
	select {
	case resp := <-result:
		checkFallbackIP(t, resp, "192.0.2.33")
	case <-ctx.Done():
		require.Fail(t, "query did not finish")
	}
	traffic.check(t, "tunnel", "direct", "attempt", "udp", "route:udp-fallback")
}

func TestUDPFallbackEncryptedRepliesAreTerminal(t *testing.T) {
	for _, stage := range []string{"tunnel", "direct"} {
		for _, tc := range []struct {
			name  string
			rcode int
			tc    bool
		}{
			{"servfail", dns.RcodeServerFailure, false},
			{"refused", dns.RcodeRefused, false},
			{"nxdomain", dns.RcodeNameError, false},
			{"nodata", dns.RcodeSuccess, false},
			{"truncated", dns.RcodeSuccess, true},
		} {
			t.Run(stage+"/"+tc.name, func(t *testing.T) {
				traffic := new(fallbackTraffic)
				cfg := udpFallbackFixture(t, traffic, func(got string, q *dns.Msg) *dns.Msg {
					if got != stage {
						return nil
					}
					resp := new(dns.Msg)
					resp.SetRcode(q, tc.rcode)
					resp.Truncated = tc.tc
					return resp
				}, func(q *dns.Msg) *dns.Msg { return makeAReply(q, "192.0.2.33") })
				s := New(cfg)
				t.Cleanup(s.CloseIdle)
				resp := s.Resolve(t.Context(), fallbackQuestion(tc.name))
				assert.Equal(t, tc.rcode, resp.Rcode, "expected an empty encrypted DNS reply, got %v", resp)
				assert.Equal(t, tc.tc, resp.Truncated, "expected an empty encrypted DNS reply, got %v", resp)
				assert.Empty(t, resp.Answer, "expected an empty encrypted DNS reply, got %v", resp)
				if stage == "tunnel" {
					traffic.check(t, "tunnel", "route:connection:fixture")
				} else {
					traffic.check(t, "tunnel", "direct", "route:direct-fallback")
				}
			})
		}
	}
}

func TestUDPFallbackDoHMediaAndEscapedPath(t *testing.T) {
	for _, mode := range []string{"tunnel", "direct", "off", "raw", "protected", "escaped-path"} {
		t.Run(mode, func(t *testing.T) {
			traffic := new(fallbackTraffic)
			cfg := udpFallbackFixture(t, traffic, func(stage string, q *dns.Msg) *dns.Msg {
				if mode == "direct" && stage == "tunnel" {
					return nil
				}
				m := new(dns.Msg)
				m.SetRcode(q, dns.RcodeNameError)
				return m
			}, func(q *dns.Msg) *dns.Msg { return makeAReply(q, "192.0.2.33") }, func(r *http.Request, w http.ResponseWriter) {
				if mode == "escaped-path" {
					assert.Equal(t, "/profile%25v1%3Fpart%23hash", r.RequestURI, "DoH request URI")
				} else {
					w.Header().Set("Content-Type", "Application/DNS-Message; charset=binary")
				}
			})
			if mode == "escaped-path" {
				up, err := model.ParseUpstream("https://" + cfg.Upstreams[0].Addr() + "/profile%25v1%3Fpart%23hash")
				require.NoError(t, err)
				cfg.Upstreams[0] = up
			}
			if mode == "off" {
				cfg.UDPFallback = netip.AddrPort{}
			}
			s := New(cfg)
			t.Cleanup(s.CloseIdle)
			q := fallbackQuestion("negative")
			var resp *dns.Msg
			switch mode {
			case "raw":
				resp, _ = s.ResolveRaw(t.Context(), q)
			case "protected":
				resp, _ = s.ResolveProtected(t.Context(), q)
			default:
				resp = s.Resolve(t.Context(), q)
			}
			want := dns.RcodeNameError
			switch mode {
			case "direct":
				traffic.check(t, "tunnel", "direct", "route:direct-fallback")
			case "off", "raw", "protected":
				traffic.check(t, "tunnel", "direct")
				want = dns.RcodeServerFailure
			default:
				traffic.check(t, "tunnel", "route:connection:fixture")
			}
			assert.Equal(t, want, resp.Rcode, "expected empty DNS response with rcode %d, got %v", want, resp)
			assert.Empty(t, resp.Answer, "expected empty DNS response with rcode %d, got %v", want, resp)
		})
	}
}

func TestUDPFallbackDoHSuccessClass(t *testing.T) {
	for _, mode := range []string{"terminal-negative", "off", "mismatched-question"} {
		t.Run(mode, func(t *testing.T) {
			traffic := new(fallbackTraffic)
			cfg := udpFallbackFixture(t, traffic, func(_ string, q *dns.Msg) *dns.Msg {
				m := new(dns.Msg)
				m.SetRcode(q, dns.RcodeNameError)
				if mode == "mismatched-question" {
					m.Question[0].Name = "not-requested.test."
				}
				return m
			}, func(q *dns.Msg) *dns.Msg { return makeAReply(q, "192.0.2.33") }, func(_ *http.Request, w http.ResponseWriter) {
				w.WriteHeader(http.StatusNonAuthoritativeInfo)
			})
			if mode == "off" {
				cfg.UDPFallback = netip.AddrPort{}
			}
			s := New(cfg)
			t.Cleanup(s.CloseIdle)
			resp := s.Resolve(t.Context(), fallbackQuestion("negative"))
			switch mode {
			case "terminal-negative":
				assert.Equal(t, dns.RcodeNameError, resp.Rcode, "want terminal NXDOMAIN, got %v", resp)
				assert.Empty(t, resp.Answer, "want terminal NXDOMAIN, got %v", resp)
				traffic.check(t, "tunnel", "route:connection:fixture")
			case "off":
				assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "want legacy SERVFAIL, got %v", resp)
				traffic.check(t, "tunnel", "direct")
			case "mismatched-question":
				checkFallbackIP(t, resp, "192.0.2.33")
				traffic.check(t, "tunnel", "direct", "attempt", "udp", "route:udp-fallback")
			}
		})
	}
}

func TestUDPFallbackDoHResponseSizeBoundary(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{"max-wire-size", 65535},
		{"one-byte-over", 65536},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const (
				dohAnswer      = "192.0.2.44"
				fallbackAnswer = "192.0.2.33"
			)
			traffic := new(fallbackTraffic)
			q := fallbackQuestion(tc.name)
			upstream := q.Copy()
			upstream.Id = 0
			// Pad a complete DNS reply with an EDNS0 padding option so the
			// boundary cases are valid DNS messages at the exact wire size.
			reply := makeAReply(upstream, dohAnswer)
			opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
			reply.Extra = []dns.RR{opt}
			wire, err := reply.Pack()
			require.NoError(t, err)
			pad := tc.size - len(wire) - 4 // EDNS0 padding option header
			require.GreaterOrEqual(t, pad, 0, "DoH reply base = %d bytes, want %d", len(wire), tc.size)
			opt.Option = []dns.EDNS0{&dns.EDNS0_PADDING{Padding: make([]byte, pad)}}
			wire, err = reply.Pack()
			require.NoError(t, err)
			require.Len(t, wire, tc.size, "padded DoH reply size")
			cfg := udpFallbackFixture(t, traffic,
				func(string, *dns.Msg) *dns.Msg { return reply.Copy() },
				func(q *dns.Msg) *dns.Msg { return makeAReply(q, fallbackAnswer) },
			)
			s := New(cfg)
			t.Cleanup(s.CloseIdle)
			resp := s.Resolve(t.Context(), q)
			if tc.size == 65535 {
				checkFallbackIP(t, resp, dohAnswer)
				traffic.check(t, "tunnel", "route:connection:fixture")
			} else {
				checkFallbackIP(t, resp, fallbackAnswer)
				traffic.check(t, "tunnel", "direct", "attempt", "udp", "route:udp-fallback")
			}
		})
	}
}

func TestUDPFallbackLocalSetupDoesNotAuthorizePlaintext(t *testing.T) {
	for _, mode := range []string{"bootstrap", "url", "pack", "id", "failed-tunnel"} {
		t.Run(mode, func(t *testing.T) {
			traffic := new(fallbackTraffic)
			cfg := udpFallbackFixture(t, traffic, func(string, *dns.Msg) *dns.Msg { return nil },
				func(q *dns.Msg) *dns.Msg { return makeAReply(q, "192.0.2.33") })
			q := fallbackQuestion("setup")
			switch mode {
			case "bootstrap":
				cfg.Bootstrap = nil
			case "url":
				cfg.Upstreams[0].Path = "relative%path"
			case "pack":
				q.Question[0].Name = "not-fully-qualified"
			case "id":
				cfg.Upstreams[0].Kind = model.UpstreamTLS
				before := nextQueryID
				var calls int
				nextQueryID = func() (uint16, error) {
					calls++
					if calls <= 2 {
						return 0, errors.New("fixture ID generation failure")
					}
					return before()
				}
				t.Cleanup(func() { nextQueryID = before })
			case "failed-tunnel":
				cfg.DialContext = func(context.Context, string, string) (net.Conn, error) {
					traffic.record("failed-tunnel")
					return nil, errors.New("fixture tunnel unavailable")
				}
			}
			s := New(cfg)
			t.Cleanup(s.CloseIdle)
			resp := s.Resolve(t.Context(), q)
			if mode == "failed-tunnel" {
				checkFallbackIP(t, resp, "192.0.2.33")
				traffic.check(t, "failed-tunnel", "direct", "attempt", "udp", "route:udp-fallback")
			} else {
				assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "expected SERVFAIL after local setup error, got %v", resp)
				traffic.check(t)
			}
		})
	}
}

func TestUDPFallbackWildcardUsesLocalDelivery(t *testing.T) {
	for _, listen := range []string{"primary", "other"} {
		t.Run(listen, func(t *testing.T) {
			traffic := new(fallbackTraffic)
			cfg := udpFallbackFixture(t, traffic, func(string, *dns.Msg) *dns.Msg { return nil },
				func(q *dns.Msg) *dns.Msg { return makeAReply(q, "192.0.2.33") })
			target := netip.MustParseAddr("192.0.2.42")
			cfg.UDPFallback = netip.AddrPortFrom(target, cfg.UDPFallback.Port())
			wildcard := netip.AddrPortFrom(netip.IPv4Unspecified(), cfg.UDPFallback.Port()).String()
			if listen == "primary" {
				cfg.Listen = wildcard
			} else {
				cfg.UDPFallbackOtherListen = wildcard
			}
			cfg.UDPFallbackLocal = func(addr netip.Addr) bool {
				traffic.record("classify")
				return addr == target
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cfg.OnUDPFallback = func() {
				traffic.record("attempt")
				cancel() // Even a broken guard must not send beyond the test host.
			}
			s := New(cfg)
			t.Cleanup(s.CloseIdle)
			resp := s.Resolve(ctx, fallbackQuestion("local"))
			assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "want SERVFAIL without attempting the wildcard listener: %v", resp)
			traffic.check(t, "tunnel", "direct", "classify")
		})
	}
}

func TestUDPFallbackClassifiesWildcardOncePerRequest(t *testing.T) {
	traffic := new(fallbackTraffic)
	cfg := udpFallbackFixture(t, traffic, func(string, *dns.Msg) *dns.Msg { return nil },
		func(q *dns.Msg) *dns.Msg { return makeAReply(q, "192.0.2.33") })
	target := netip.MustParseAddr("192.0.2.42")
	port := cfg.UDPFallback.Port()
	cfg.UDPFallback = netip.AddrPortFrom(target, port)
	cfg.Listen = netip.AddrPortFrom(netip.IPv4Unspecified(), port).String()
	local := false
	cfg.UDPFallbackLocal = func(addr netip.Addr) bool {
		traffic.record("classify")
		assert.Equal(t, target, addr, "classify addr")
		return local
	}
	var cancel context.CancelFunc
	cfg.OnUDPFallback = func() {
		traffic.record("attempt")
		cancel() // Keep all traffic on the test host.
	}
	s := New(cfg)
	t.Cleanup(s.CloseIdle)
	// A UDP listener configured as 0.0.0.0 may be bound to a dual-stack socket.
	bound := netip.AddrPortFrom(netip.IPv6Unspecified(), port)
	s.boundUDP.Store(&bound)
	for _, local = range []bool{false, true} {
		var ctx context.Context
		ctx, cancel = context.WithCancel(t.Context())
		resp := s.Resolve(ctx, fallbackQuestion("local"))
		cancel()
		assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "want SERVFAIL without sending a datagram, got %v", resp)
		if local {
			traffic.check(t, "tunnel", "direct", "classify")
		} else {
			traffic.check(t, "tunnel", "direct", "classify", "attempt")
		}
	}
}

func TestUDPFallbackDoesNotEscalateTCP(t *testing.T) {
	traffic := new(fallbackTraffic)
	cfg := udpFallbackFixture(t, traffic, func(string, *dns.Msg) *dns.Msg { return nil }, func(q *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Truncated = true
		return m
	})
	var admission Admission
	admission.Resume()
	cfg.Admission = &admission
	s := startServer(t, cfg)
	resp := query(t, s.Addr(), "udp", "truncated.test", dns.TypeA)
	assert.True(t, resp.Truncated, "want the valid truncated UDP reply, got %v", resp)
	assert.Equal(t, dns.RcodeSuccess, resp.Rcode, "want the valid truncated UDP reply, got %v", resp)
	traffic.check(t, "tunnel", "direct", "attempt", "udp", "route:udp-fallback")
}

func TestUDPFallbackAfterDoTTimeouts(t *testing.T) {
	traffic := new(fallbackTraffic)
	tunnel, _ := startDoTUpstream(t, func(*dns.Msg) *dns.Msg {
		traffic.record("tunnel")
		return nil
	})
	direct, roots := startDoTUpstream(t, func(*dns.Msg) *dns.Msg {
		traffic.record("direct")
		return nil
	})
	udp := startUDPTCPUpstream(t, func(network string, q *dns.Msg) *dns.Msg {
		traffic.record(network)
		return makeAReply(q, "192.0.2.33")
	})
	s := New(Config{
		Upstreams:        []model.Upstream{direct},
		Bootstrap:        map[string]string{direct.Host: "127.0.0.1"},
		RequireBootstrap: true,
		TLSRoots:         roots,
		Timeout:          250 * time.Millisecond,
		Route:            "connection:fixture",
		DirectFallback:   true,
		UDPFallback:      netip.AddrPortFrom(netip.MustParseAddr(udp.Host), udp.Port),
		OnUDPFallback:    func() { traffic.record("attempt") },
		OnRoute:          func(route string) { traffic.record("route:" + route) },
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), tunnel.Port)
			return (&net.Dialer{}).DialContext(ctx, network, addr.String())
		},
	})
	t.Cleanup(s.CloseIdle)
	checkFallbackIP(t, s.Resolve(t.Context(), fallbackQuestion("timeout")), "192.0.2.33")
	traffic.check(t, "tunnel", "direct", "attempt", "udp", "route:udp-fallback")
}

func TestUDPFallbackFailedReplyStillAuditsAttempt(t *testing.T) {
	traffic := new(fallbackTraffic)
	cfg := udpFallbackFixture(t, traffic, func(string, *dns.Msg) *dns.Msg { return nil }, func(q *dns.Msg) *dns.Msg {
		m := makeAReply(q, "192.0.2.33")
		m.Question[0].Name = "not-requested.test."
		return m
	})
	var logs bytes.Buffer
	cfg.Log = slog.New(slog.NewTextHandler(&logs, nil))
	s := New(cfg)
	t.Cleanup(s.CloseIdle)
	for range 2 {
		resp := s.Resolve(t.Context(), fallbackQuestion("mismatch"))
		assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "want synthetic SERVFAIL after the rejected reply, got %v", resp)
		traffic.check(t, "tunnel", "direct", "attempt", "udp")
	}
	got := logs.String()
	assert.Contains(t, got, "level=WARN", "missing bounded warning")
	assert.Equal(t, 1, strings.Count(got, "reason=response-mismatch"), "missing or repeated bounded warning: %s", got)
	for _, private := range []string{"mismatch.test.", "not-requested.test.", cfg.UDPFallback.String(), cfg.Upstreams[0].Addr(), "DNS response mismatch"} {
		assert.NotContains(t, got, private, "fallback diagnostic disclosed %q", private)
	}
}

func TestUDPFallbackPolicyGuards(t *testing.T) {
	for _, name := range []string{"off", "raw", "protected", "strict", "blocked", "not-tunnel", "no-dialer", "self", "wildcard", "other-listener"} {
		t.Run(name, func(t *testing.T) {
			traffic := new(fallbackTraffic)
			cfg := udpFallbackFixture(t, traffic, func(string, *dns.Msg) *dns.Msg { return nil },
				func(q *dns.Msg) *dns.Msg { return makeAReply(q, "192.0.2.33") })
			var logs bytes.Buffer
			cfg.Log = slog.New(slog.NewTextHandler(&logs, nil))
			wantEvents := []string{"tunnel", "direct"}
			switch name {
			case "off":
				cfg.UDPFallback = netip.AddrPort{}
			case "strict":
				cfg.DirectFallback = false
				wantEvents = []string{"tunnel"}
			case "blocked":
				cfg.BlockReason = func(string) string { return "fixture" }
				wantEvents = nil
			case "not-tunnel":
				cfg.Route = "direct"
			case "no-dialer":
				cfg.DialContext = nil
				wantEvents = []string{"direct", "direct"}
			case "self":
				cfg.Listen = cfg.UDPFallback.String()
			case "wildcard":
				cfg.Listen = netip.AddrPortFrom(netip.IPv4Unspecified(), cfg.UDPFallback.Port()).String()
			case "other-listener":
				cfg.UDPFallbackOtherListen = cfg.UDPFallback.String()
			}
			s := New(cfg)
			t.Cleanup(s.CloseIdle)
			q := fallbackQuestion(name)
			switch name {
			case "raw":
				resp, received := s.ResolveRaw(t.Context(), q)
				assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "raw returned %v at %v", resp, received)
				assert.True(t, received.IsZero(), "raw returned %v at %v", resp, received)
			case "protected":
				resp, received := s.ResolveProtected(t.Context(), q)
				assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "protected returned %v at %v", resp, received)
				assert.True(t, received.IsZero(), "protected returned %v at %v", resp, received)
			default:
				resp := s.Resolve(t.Context(), q)
				if name == "blocked" {
					checkFallbackIP(t, resp, "0.0.0.0")
				} else {
					assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "want SERVFAIL without plaintext, got %v", resp)
				}
			}
			traffic.check(t, wantEvents...)
			if name == "self" {
				got := logs.String()
				assert.Contains(t, got, "level=WARN", "missing self-listener diagnostic")
				assert.Contains(t, got, "reason=self-listener", "missing self-listener diagnostic")
				assert.NotContains(t, got, cfg.Listen, "unredacted self-listener diagnostic")
				assert.NotContains(t, got, q.Question[0].Name, "unredacted self-listener diagnostic")
			}
		})
	}
}

func TestUDPFallbackCancellation(t *testing.T) {
	for _, stage := range []string{"tunnel", "direct", "retired", "closed"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			traffic := new(fallbackTraffic)
			cfg := udpFallbackFixture(t, traffic, func(got string, _ *dns.Msg) *dns.Msg {
				if got == stage {
					cancel()
				}
				return nil
			}, func(q *dns.Msg) *dns.Msg { return makeAReply(q, "192.0.2.33") })
			var logs bytes.Buffer
			cfg.Log = slog.New(slog.NewTextHandler(&logs, nil))
			if stage == "retired" {
				// A canceled tunnel generation need not cancel the caller's context.
				cfg.DialContext = func(context.Context, string, string) (net.Conn, error) {
					return nil, errors.Join(errors.New("tunnel generation retired"), context.Canceled)
				}
			}
			s := New(cfg)
			t.Cleanup(s.CloseIdle)
			if stage == "closed" {
				s.CloseIdle()
			}
			resp := s.Resolve(ctx, fallbackQuestion("canceled"))
			assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "want SERVFAIL after cancellation, got %v", resp)
			assert.Zero(t, logs.Len(), "unexpected warning after cancellation: %s", &logs)
			switch stage {
			case "tunnel":
				traffic.check(t, "tunnel")
			case "direct":
				traffic.check(t, "tunnel", "direct")
			default:
				traffic.check(t)
			}
		})
	}
}

func TestUDPFallbackPolicyRetirementSuppressesPackets(t *testing.T) {
	for _, mode := range []string{"policy-denied", "policy-retired-during-audit", "socket-admission-retired", "explicit-admission-retired-during-audit", "explicit-admission-suspended"} {
		t.Run(mode, func(t *testing.T) {
			traffic := new(fallbackTraffic)
			var active atomic.Bool
			active.Store(mode != "policy-denied")
			var admission Admission
			if mode != "explicit-admission-suspended" {
				admission.Resume()
			}

			cfg := udpFallbackFixture(t, traffic, func(stage string, _ *dns.Msg) *dns.Msg {
				if mode == "socket-admission-retired" && stage == "direct" {
					admission.Suspend()
					admission.Resume()
				}
				return nil
			}, func(q *dns.Msg) *dns.Msg { return makeAReply(q, "192.0.2.33") })
			var logs bytes.Buffer
			cfg.Log = slog.New(slog.NewTextHandler(&logs, nil))
			cfg.AllowUDPFallback = func(context.Context) bool { return active.Load() }
			cfg.OnUDPFallback = func() {
				traffic.record("attempt")
				if mode == "policy-retired-during-audit" {
					active.Store(false)
				}
				if mode == "explicit-admission-retired-during-audit" {
					admission.Suspend()
					admission.Resume()
				}
			}
			var resp *dns.Msg
			if mode == "socket-admission-retired" {
				cfg.Admission = &admission
				s := startServer(t, cfg)
				resp = query(t, s.Addr(), "udp", "retired.test", dns.TypeA)
			} else {
				if strings.HasPrefix(mode, "explicit-admission-") {
					cfg.Admission = &admission
				}
				s := New(cfg)
				t.Cleanup(s.CloseIdle)
				resp = s.Resolve(t.Context(), fallbackQuestion("retired"))
			}
			assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "want SERVFAIL after retirement, got %v", resp)
			assert.Zero(t, logs.Len(), "unexpected warning after retirement: %s", &logs)
			switch mode {
			case "policy-retired-during-audit", "explicit-admission-retired-during-audit":
				traffic.check(t, "tunnel", "direct", "attempt")
			case "explicit-admission-suspended":
				traffic.check(t)
			default:
				traffic.check(t, "tunnel", "direct")
			}
		})
	}
}

func TestUDPFallbackDatagramCannotWriteAfterSuspension(t *testing.T) {
	receiver, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer receiver.Close()
	sender, err := net.DialUDP("udp", nil, receiver.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer sender.Close()
	var gate Admission
	gate.Resume()
	_, gen := gate.begin(t.Context(), nil)
	socket := connectedDatagram{admittedDatagram{sender, udpAdmission{&gate, gen}, func() bool { return true }}}
	require.NoError(t, socket.SetWriteDeadline(time.Now().Add(time.Second)))
	wire, err := fallbackQuestion("late").Pack()
	require.NoError(t, err)
	_, err = socket.Write(wire)
	require.NoError(t, err, "admitted packet")
	require.NoError(t, receiver.SetReadDeadline(time.Now().Add(time.Second)))
	packet := make([]byte, 512)
	n, _, err := receiver.ReadFrom(packet)
	require.NoError(t, err, "admitted packet not received")
	require.Equal(t, wire, packet[:n], "admitted packet not received")

	// The UDP socket is connected and writable, but the retired query must
	// not publish even if the gate is open again for a different generation.
	gate.Suspend()
	gate.Resume()
	n, err = socket.Write(wire)
	assert.Zero(t, n, "retired generation wrote bytes")
	assert.ErrorIs(t, err, context.Canceled, "retired generation write error")
	require.NoError(t, receiver.SetReadDeadline(time.Now().Add(25*time.Millisecond)))
	var timeout net.Error
	n, _, err = receiver.ReadFrom(packet)
	assert.Zero(t, n, "unexpected packet after suspension")
	if assert.ErrorAs(t, err, &timeout, "unexpected packet after suspension") {
		assert.True(t, timeout.Timeout(), "unexpected packet after suspension: err=%v", err)
	}
}
