package dnsfront

import (
	"context"
	"errors"
	"io"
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

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// staleWriteConn wraps a real TCP connection so a test can deterministically
// trigger a closed-socket write error while HTTP/2's readLoop still keeps the
// pooled ClientConn alive.
type staleWriteConn struct {
	net.Conn
	failWrite   atomic.Bool
	writeErr    error
	onWrite     func()
	onWriteOnce sync.Once
	writeErrors atomic.Int32
	closed      atomic.Bool
}

func (c *staleWriteConn) Write(p []byte) (int, error) {
	if c.failWrite.Load() {
		c.writeErrors.Add(1)
		if c.onWrite != nil {
			c.onWriteOnce.Do(c.onWrite)
		}
		if c.writeErr != nil {
			return 0, c.writeErr
		}
		_ = c.Conn.Close()
	}
	return c.Conn.Write(p)
}

func (c *staleWriteConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func startHTTP2DoHUpstream(t *testing.T, handle func(w http.ResponseWriter, r *http.Request, q *dns.Msg)) (*httptest.Server, model.Upstream) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("DoH request protocol = %s, want HTTP/2", r.Proto)
		}
		if r.Method != http.MethodPost {
			t.Errorf("DoH request method = %s, want POST", r.Method)
		}
		if r.Header.Get("Idempotency-Key") != "" || r.Header.Get("X-Idempotency-Key") != "" {
			t.Errorf("unexpected idempotency header on DoH request: %v", r.Header)
		}
		raw, err := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err != nil || q.Unpack(raw) != nil || len(q.Question) != 1 {
			t.Errorf("DoH server received invalid DNS wire body: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		handle(w, r, q)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	u, err := model.ParseUpstream("https://" + net.JoinHostPort(srv.Certificate().DNSNames[0], port) + "/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	return srv, u
}

func writeDoHReply(t *testing.T, w http.ResponseWriter, q *dns.Msg, ip string) {
	t.Helper()
	wire, err := makeAReply(q, ip).Pack()
	if err != nil {
		t.Errorf("pack DNS reply: %v", err)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(wire)
}

func TestExchangeDoHRetriesStalePooledHTTP2Conn(t *testing.T) {
	cases := []struct {
		name     string
		writeErr error
	}{
		{
			// Returning a write error without pre-closing the TCP socket keeps
			// http2's readLoop parked, proving http2 synchronously marks the
			// ClientConn closed on write error so the retry dials fresh.
			name:     "write_error_evicts_http2_conn",
			writeErr: &net.OpError{Op: "write", Net: "tcp", Err: net.ErrClosed},
		},
		{
			// Closing the real TCP socket during Write reproduces the exact
			// OS closed-socket error observed on selector switch.
			name: "closed_socket_write",
		},
		{
			// Concurrent tls.Conn.Close during http2 teardown causes writers
			// on the reused connection to observe crypto/tls's errShutdown.
			name:     "tls_protocol_shutdown",
			writeErr: errors.New("tls: protocol is shutdown"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var queries atomic.Int32
			srv, u := startHTTP2DoHUpstream(t, func(w http.ResponseWriter, _ *http.Request, q *dns.Msg) {
				queries.Add(1)
				writeDoHReply(t, w, q, "192.0.2.41")
			})

			var dials atomic.Int32
			var firstConn atomic.Pointer[staleWriteConn]
			var routes []string
			s := New(Config{
				Upstreams:        []model.Upstream{u},
				Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
				RequireBootstrap: true,
				TLSRoots:         srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
				Route:            "connection:vpn",
				OnRoute:          func(route string) { routes = append(routes, route) },
				Timeout:          2 * time.Second,
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					raw, err := (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
					if err != nil {
						return nil, err
					}
					if dials.Add(1) == 1 {
						wrapped := &staleWriteConn{Conn: raw, writeErr: tc.writeErr}
						firstConn.Store(wrapped)
						return wrapped, nil
					}
					return raw, nil
				},
			})
			defer s.CloseIdle()

			// Warm the pooled HTTP/2 connection.
			resp := s.Resolve(context.Background(), new(dns.Msg).SetQuestion("warm.example.", dns.TypeA))
			if resp.Rcode != dns.RcodeSuccess || firstA(resp) != "192.0.2.41" {
				t.Fatalf("warm query = %s/%q, want NOERROR/192.0.2.41", dns.RcodeToString[resp.Rcode], firstA(resp))
			}
			if dials.Load() != 1 || queries.Load() != 1 {
				t.Fatalf("after warm query: dials=%d queries=%d, want 1/1", dials.Load(), queries.Load())
			}

			// Simulate a selector switch closing the pooled TCP socket before http2's readLoop evicts it.
			conn1 := firstConn.Load()
			if conn1 == nil {
				t.Fatal("first connection was not captured")
			}
			conn1.failWrite.Store(true)

			resp = s.Resolve(context.Background(), new(dns.Msg).SetQuestion("switched.example.", dns.TypeA))
			if conn1.writeErrors.Load() == 0 {
				t.Fatal("expected stale connection to fail on write")
			}
			if !conn1.closed.Load() {
				t.Fatal("expected http2 to close the failed pooled connection before retry")
			}
			if resp.Rcode != dns.RcodeSuccess || firstA(resp) != "192.0.2.41" {
				t.Fatalf("switched query = %s/%q, want NOERROR/192.0.2.41", dns.RcodeToString[resp.Rcode], firstA(resp))
			}
			if dials.Load() != 2 || queries.Load() != 2 {
				t.Fatalf("after switched query: dials=%d queries=%d, want 2/2", dials.Load(), queries.Load())
			}
			if !s.ups[0].available(time.Now()) {
				t.Fatal("DoH upstream was marked down after recovering from stale pooled HTTP/2 conn")
			}

			// Subsequent query reuses the freshly dialed HTTP/2 connection.
			resp = s.Resolve(context.Background(), new(dns.Msg).SetQuestion("reused-again.example.", dns.TypeA))
			if resp.Rcode != dns.RcodeSuccess || firstA(resp) != "192.0.2.41" {
				t.Fatalf("third query = %s/%q, want NOERROR/192.0.2.41", dns.RcodeToString[resp.Rcode], firstA(resp))
			}
			if dials.Load() != 2 || queries.Load() != 3 {
				t.Fatalf("after third query: dials=%d queries=%d, want 2/3", dials.Load(), queries.Load())
			}
			if len(routes) != 3 || routes[0] != "connection:vpn" || routes[1] != "connection:vpn" || routes[2] != "connection:vpn" {
				t.Fatalf("routes = %v, want three connection:vpn entries", routes)
			}
		})
	}
}

func TestExchangeDoHDoesNotRetryFreshFailure(t *testing.T) {
	t.Run("dial_error", func(t *testing.T) {
		var dials atomic.Int32
		u := model.Upstream{Kind: model.UpstreamHTTPS, Host: "dns.example", Port: 443, Path: "/dns-query"}
		s := New(Config{
			Upstreams:        []model.Upstream{u},
			Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
			RequireBootstrap: true,
			Timeout:          time.Second,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: net.ErrClosed}
			},
		})
		defer s.CloseIdle()

		resp := s.Resolve(context.Background(), new(dns.Msg).SetQuestion("dial-fail.example.", dns.TypeA))
		if resp.Rcode != dns.RcodeServerFailure {
			t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
		}
		if dials.Load() != 1 {
			t.Fatalf("dials = %d, want 1 (fresh dial failure must not retry)", dials.Load())
		}
	})

	t.Run("fresh_conn_closed_before_response", func(t *testing.T) {
		var queries, dials atomic.Int32
		var firstConn atomic.Pointer[net.Conn]
		srv, u := startHTTP2DoHUpstream(t, func(w http.ResponseWriter, _ *http.Request, _ *dns.Msg) {
			queries.Add(1)
			// Close the client side of the newly dialed socket before writing any response headers.
			if c := firstConn.Load(); c != nil {
				_ = (*c).Close()
			}
			// Keep handler from writing response headers while client observes closed conn.
			<-t.Context().Done()
		})
		s := New(Config{
			Upstreams:        []model.Upstream{u},
			Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
			RequireBootstrap: true,
			TLSRoots:         srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
			Timeout:          time.Second,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials.Add(1)
				raw, err := (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
				if err != nil {
					return nil, err
				}
				firstConn.Store(&raw)
				return raw, nil
			},
		})
		defer s.CloseIdle()

		resp := s.Resolve(context.Background(), new(dns.Msg).SetQuestion("fresh-close.example.", dns.TypeA))
		if resp.Rcode != dns.RcodeServerFailure {
			t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
		}
		if dials.Load() != 1 || queries.Load() != 1 {
			t.Fatalf("dials=%d queries=%d, want 1/1 (fresh conn failure must not retry)", dials.Load(), queries.Load())
		}
	})
}

func TestExchangeDoHDoesNotRetryNonTransportOrCanceledReusedErrors(t *testing.T) {
	t.Run("malformed_redirect_location", func(t *testing.T) {
		var queries, dials atomic.Int32
		srv, u := startHTTP2DoHUpstream(t, func(w http.ResponseWriter, _ *http.Request, q *dns.Msg) {
			if queries.Add(1) == 1 {
				writeDoHReply(t, w, q, "192.0.2.50")
				return
			}
			w.Header().Set("Location", "http://[::1")
			w.WriteHeader(http.StatusTemporaryRedirect)
		})
		s := New(Config{
			Upstreams:        []model.Upstream{u},
			Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
			RequireBootstrap: true,
			TLSRoots:         srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
			Timeout:          time.Second,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials.Add(1)
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			},
		})
		defer s.CloseIdle()

		if resp := s.Resolve(context.Background(), new(dns.Msg).SetQuestion("warm.example.", dns.TypeA)); resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("warm query rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
		}
		resp := s.Resolve(context.Background(), new(dns.Msg).SetQuestion("bad-redirect.example.", dns.TypeA))
		if resp.Rcode != dns.RcodeServerFailure {
			t.Fatalf("redirect query rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
		}
		if dials.Load() != 1 || queries.Load() != 2 {
			t.Fatalf("dials=%d queries=%d, want 1/2 (malformed redirect must not retry)", dials.Load(), queries.Load())
		}
	})

	t.Run("http2_stream_reset", func(t *testing.T) {
		var queries, dials atomic.Int32
		srv, u := startHTTP2DoHUpstream(t, func(w http.ResponseWriter, _ *http.Request, q *dns.Msg) {
			if queries.Add(1) == 1 {
				writeDoHReply(t, w, q, "192.0.2.51")
				return
			}
			// ErrAbortHandler causes net/http's HTTP/2 server to send RST_STREAM
			// (INTERNAL_ERROR) without writing response headers.
			panic(http.ErrAbortHandler)
		})
		s := New(Config{
			Upstreams:        []model.Upstream{u},
			Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
			RequireBootstrap: true,
			TLSRoots:         srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
			Timeout:          time.Second,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials.Add(1)
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			},
		})
		defer s.CloseIdle()

		if resp := s.Resolve(context.Background(), new(dns.Msg).SetQuestion("warm.example.", dns.TypeA)); resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("warm query rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
		}
		resp := s.Resolve(context.Background(), new(dns.Msg).SetQuestion("rst-stream.example.", dns.TypeA))
		if resp.Rcode != dns.RcodeServerFailure {
			t.Fatalf("rst_stream query rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
		}
		if dials.Load() != 1 || queries.Load() != 2 {
			t.Fatalf("dials=%d queries=%d, want 1/2 (HTTP/2 stream error must not retry)", dials.Load(), queries.Load())
		}
	})

	t.Run("retired_generation_canceled_write", func(t *testing.T) {
		var queries, dials atomic.Int32
		var firstConn atomic.Pointer[staleWriteConn]
		srv, u := startHTTP2DoHUpstream(t, func(w http.ResponseWriter, _ *http.Request, q *dns.Msg) {
			queries.Add(1)
			writeDoHReply(t, w, q, "192.0.2.52")
		})
		s := New(Config{
			Upstreams:        []model.Upstream{u},
			Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
			RequireBootstrap: true,
			TLSRoots:         srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
			Timeout:          time.Second,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				raw, err := (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
				if err != nil {
					return nil, err
				}
				if dials.Add(1) == 1 {
					wrapped := &staleWriteConn{Conn: raw, writeErr: context.Canceled}
					firstConn.Store(wrapped)
					return wrapped, nil
				}
				return raw, nil
			},
		})
		defer s.CloseIdle()

		if resp := s.Resolve(context.Background(), new(dns.Msg).SetQuestion("warm.example.", dns.TypeA)); resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("warm query rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
		}
		firstConn.Load().failWrite.Store(true)

		resp := s.Resolve(context.Background(), new(dns.Msg).SetQuestion("retired.example.", dns.TypeA))
		if resp.Rcode != dns.RcodeServerFailure {
			t.Fatalf("retired query rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
		}
		if dials.Load() != 1 || queries.Load() != 1 {
			t.Fatalf("dials=%d queries=%d, want 1/1 (canceled conn write must fail closed without retry)", dials.Load(), queries.Load())
		}
	})
}

func TestExchangeDoHRetriesStalePooledHTTP2ConnWithUDPFallback(t *testing.T) {
	var traffic fallbackTraffic
	tunnelSrv, _ := startHTTP2DoHUpstream(t, func(w http.ResponseWriter, _ *http.Request, q *dns.Msg) {
		traffic.record("tunnel")
		writeDoHReply(t, w, q, "192.0.2.61")
	})
	directSrv, u := startHTTP2DoHUpstream(t, func(w http.ResponseWriter, _ *http.Request, q *dns.Msg) {
		traffic.record("direct")
		writeDoHReply(t, w, q, "192.0.2.62")
	})
	udpUpstream := startUDPTCPUpstream(t, func(network string, q *dns.Msg) *dns.Msg {
		traffic.record(network)
		return makeAReply(q, "192.0.2.63")
	})

	var tunnelDials atomic.Int32
	var failSecondDial atomic.Bool
	var firstConn atomic.Pointer[staleWriteConn]
	s := New(Config{
		Upstreams:        []model.Upstream{u},
		Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
		RequireBootstrap: true,
		TLSRoots:         directSrv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		Timeout:          time.Second,
		Route:            "connection:fixture",
		DirectFallback:   true,
		UDPFallback:      netip.AddrPortFrom(netip.MustParseAddr(udpUpstream.Host), udpUpstream.Port),
		OnUDPFallback:    func() { traffic.record("attempt") },
		OnRoute:          func(route string) { traffic.record("route:" + route) },
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			n := tunnelDials.Add(1)
			if failSecondDial.Load() && n >= 3 {
				return nil, errors.New("tunnel unavailable")
			}
			raw, err := (&net.Dialer{}).DialContext(ctx, network, tunnelSrv.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			wrapped := &staleWriteConn{Conn: raw}
			firstConn.Store(wrapped)
			return wrapped, nil
		},
	})
	defer s.CloseIdle()

	// Warm the tunnel HTTP/2 pool.
	resp := s.Resolve(context.Background(), fallbackQuestion("warm"))
	checkFallbackIP(t, resp, "192.0.2.61")
	traffic.check(t, "tunnel", "route:connection:fixture")

	// Stale pooled HTTP/2 conn fails on write: must recover on tunnel without falling back to direct or plaintext UDP.
	conn1 := firstConn.Load()
	conn1.failWrite.Store(true)

	resp = s.Resolve(context.Background(), fallbackQuestion("switched"))
	if conn1.writeErrors.Load() == 0 {
		t.Fatal("expected stale tunnel connection to fail on write")
	}
	checkFallbackIP(t, resp, "192.0.2.61")
	traffic.check(t, "tunnel", "route:connection:fixture")
	if tunnelDials.Load() != 2 {
		t.Fatalf("tunnelDials = %d, want 2", tunnelDials.Load())
	}
	s.ups[0].mu.Lock()
	tunnelDown := !s.ups[0].clientDownUntil[0].IsZero()
	s.ups[0].mu.Unlock()
	if tunnelDown {
		t.Fatal("tunnel cooldown was set after recovering from stale pooled HTTP/2 conn")
	}

	// If both the stale pooled conn and the fresh tunnel retry fail, normal encrypted fallback to direct still works.
	failSecondDial.Store(true)
	conn2 := firstConn.Load()
	conn2.failWrite.Store(true)

	resp = s.Resolve(context.Background(), fallbackQuestion("tunnel-down"))
	if conn2.writeErrors.Load() == 0 {
		t.Fatal("expected second stale tunnel connection to fail on write")
	}
	checkFallbackIP(t, resp, "192.0.2.62")
	traffic.check(t, "direct", "route:direct-fallback")
	if tunnelDials.Load() != 3 {
		t.Fatalf("tunnelDials = %d, want 3 (one fresh retry only)", tunnelDials.Load())
	}
	s.ups[0].mu.Lock()
	tunnelDownAfterFail := !s.ups[0].clientDownUntil[0].IsZero()
	s.ups[0].mu.Unlock()
	if !tunnelDownAfterFail {
		t.Fatal("expected tunnel cooldown to be recorded after both stale conn and fresh retry failed")
	}
}

func TestExchangeDoHStaleRetrySharesContextBudget(t *testing.T) {
	srv, u := startHTTP2DoHUpstream(t, func(w http.ResponseWriter, _ *http.Request, q *dns.Msg) {
		writeDoHReply(t, w, q, "192.0.2.71")
	})

	var dials atomic.Int32
	var firstConn atomic.Pointer[staleWriteConn]
	var retryMu sync.Mutex
	var retryDeadlines []time.Time
	var missingDeadline atomic.Bool
	const budget = 150 * time.Millisecond
	s := New(Config{
		Upstreams:        []model.Upstream{u},
		Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
		RequireBootstrap: true,
		TLSRoots:         srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		Timeout:          2 * time.Second,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				raw, err := (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
				if err != nil {
					return nil, err
				}
				wrapped := &staleWriteConn{Conn: raw, writeErr: &net.OpError{Op: "write", Net: "tcp", Err: net.ErrClosed}}
				firstConn.Store(wrapped)
				return wrapped, nil
			}
			if dl, ok := ctx.Deadline(); ok {
				retryMu.Lock()
				retryDeadlines = append(retryDeadlines, dl)
				retryMu.Unlock()
			} else {
				missingDeadline.Store(true)
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-t.Context().Done():
				return nil, t.Context().Err()
			}
		},
	})
	defer s.CloseIdle()

	// Use udpFallback=true so tr.DialContext bridges the attempt deadline onto DialContext.
	if _, err := s.exchangeTransport(context.Background(), u, new(dns.Msg).SetQuestion("warm.example.", dns.TypeA), false, true); err != nil {
		t.Fatalf("warm exchange failed: %v", err)
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("after warm exchange: dials = %d, want 1", got)
	}
	firstConn.Load().failWrite.Store(true)

	callerDeadline := time.Now().Add(budget)
	ctx, cancel := context.WithDeadline(context.Background(), callerDeadline)
	defer cancel()
	start := time.Now()
	_, err := s.exchangeTransport(ctx, u, new(dns.Msg).SetQuestion("budget.example.", dns.TypeA), false, true)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error when retry dial blocks until deadline")
	}
	if !isExchangeTimeout(err) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want wrapped timeout/DeadlineExceeded", err)
	}
	if !strings.Contains(err.Error(), "DoH retry after stale pooled connection") {
		t.Fatalf("err = %v, want stale-retry wrapped error", err)
	}
	// Under -race, net/http Transport.getConn can start a speculative background
	// dial concurrently with idle-pool delivery before the stale retry dials.
	if dials.Load() < 2 {
		t.Fatalf("dials = %d, want at least 2", dials.Load())
	}
	if missingDeadline.Load() {
		t.Fatal("retry dial context did not carry a deadline")
	}
	retryMu.Lock()
	deadlines := append([]time.Time(nil), retryDeadlines...)
	retryMu.Unlock()
	if len(deadlines) == 0 {
		t.Fatal("retry dial context did not record a deadline")
	}
	for _, gotDeadline := range deadlines {
		if gotDeadline.After(callerDeadline) {
			t.Fatalf("retry dial deadline %v exceeded caller deadline %v", gotDeadline, callerDeadline)
		}
	}
	if elapsed > 3*budget {
		t.Fatalf("stale retry exceeded caller budget: elapsed=%s, budget=%s", elapsed, budget)
	}
}

func TestExchangeDoHRetryErrorClassificationAndContext(t *testing.T) {
	t.Run("isClosedReusedDoHError_goaway_and_tls_remote_error", func(t *testing.T) {
		goAwayErr := errors.New(`http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=NO_ERROR, debug=""`)
		if !isClosedReusedDoHError(goAwayErr) {
			t.Fatalf("isClosedReusedDoHError(%q) = false, want true", goAwayErr)
		}
		for _, nonGraceful := range []string{
			`http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=ENHANCE_YOUR_CALM, debug=""`,
			`http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=PROTOCOL_ERROR, debug=", ErrCode=NO_ERROR"`,
		} {
			if isClosedReusedDoHError(errors.New(nonGraceful)) {
				t.Fatalf("isClosedReusedDoHError(%q) = true, want false", nonGraceful)
			}
		}
		tlsAlertErr := &net.OpError{Op: "remote error", Net: "tcp", Err: errors.New("tls: bad certificate")}
		if isClosedReusedDoHError(tlsAlertErr) {
			t.Fatalf("isClosedReusedDoHError(%q) = true, want false", tlsAlertErr)
		}
	})

	t.Run("retry_failure_preserves_both_causes_without_url", func(t *testing.T) {
		srv, u := startHTTP2DoHUpstream(t, func(w http.ResponseWriter, _ *http.Request, q *dns.Msg) {
			writeDoHReply(t, w, q, "192.0.2.72")
		})
		u.Path = "/private-profile-token/dns-query"

		var dials atomic.Int32
		var firstConn atomic.Pointer[staleWriteConn]
		firstErr := &net.OpError{Op: "write", Net: "tcp", Err: net.ErrClosed}
		retrySentinel := errors.New("fresh dial refused")
		s := New(Config{
			Upstreams:        []model.Upstream{u},
			Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
			RequireBootstrap: true,
			TLSRoots:         srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
			Timeout:          time.Second,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				if dials.Add(1) == 1 {
					raw, err := (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
					if err != nil {
						return nil, err
					}
					wrapped := &staleWriteConn{Conn: raw, writeErr: firstErr}
					firstConn.Store(wrapped)
					return wrapped, nil
				}
				return nil, retrySentinel
			},
		})
		defer s.CloseIdle()

		if _, err := s.exchangeTransport(context.Background(), u, new(dns.Msg).SetQuestion("warm.example.", dns.TypeA), false, false); err != nil {
			t.Fatalf("warm exchange failed: %v", err)
		}
		firstConn.Load().failWrite.Store(true)

		_, err := s.exchangeTransport(context.Background(), u, new(dns.Msg).SetQuestion("both-fail.example.", dns.TypeA), false, false)
		if err == nil {
			t.Fatal("expected error when both stale conn and fresh retry fail")
		}
		if !errors.Is(err, retrySentinel) {
			t.Fatalf("errors.Is(%v, retrySentinel) = false, want true", err)
		}
		if !strings.Contains(err.Error(), firstErr.Error()) {
			t.Fatalf("err = %q, want first stale-conn cause %q included", err.Error(), firstErr.Error())
		}
		if strings.Contains(err.Error(), "private-profile-token") {
			t.Fatalf("err = %q leaked private DoH URL path", err.Error())
		}
		if dials.Load() != 2 {
			t.Fatalf("dials = %d, want 2", dials.Load())
		}
	})
}

func TestExchangeDoHRetiredLifecycleSkipsStaleRetry(t *testing.T) {
	t.Run("close_idle_blocks_retry", func(t *testing.T) {
		srv, u := startHTTP2DoHUpstream(t, func(w http.ResponseWriter, _ *http.Request, q *dns.Msg) {
			writeDoHReply(t, w, q, "192.0.2.81")
		})

		var dials atomic.Int32
		var firstConn atomic.Pointer[staleWriteConn]
		s := New(Config{
			Upstreams:        []model.Upstream{u},
			Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
			RequireBootstrap: true,
			TLSRoots:         srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
			Timeout:          time.Second,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				raw, err := (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
				if err != nil {
					return nil, err
				}
				if dials.Add(1) == 1 {
					wrapped := &staleWriteConn{
						Conn:     raw,
						writeErr: &net.OpError{Op: "write", Net: "tcp", Err: net.ErrClosed},
					}
					firstConn.Store(wrapped)
					return wrapped, nil
				}
				return raw, nil
			},
		})
		defer s.CloseIdle()

		if _, err := s.exchangeTransport(context.Background(), u, new(dns.Msg).SetQuestion("warm.example.", dns.TypeA), false, false); err != nil {
			t.Fatalf("warm exchange failed: %v", err)
		}
		conn1 := firstConn.Load()
		conn1.onWrite = s.CloseIdle
		conn1.failWrite.Store(true)

		// Pass an uncanceled caller context so only s.lifetime cancellation is observable.
		_, err := s.exchangeTransport(context.Background(), u, new(dns.Msg).SetQuestion("retired-server.example.", dns.TypeA), false, false)
		if err == nil {
			t.Fatal("expected error after server CloseIdle during stale write")
		}
		if conn1.writeErrors.Load() == 0 {
			t.Fatal("expected stale connection to fail on write")
		}
		if dials.Load() != 1 {
			t.Fatalf("dials = %d, want 1 (CloseIdle must suppress stale retry)", dials.Load())
		}
	})

	t.Run("udp_fallback_admission_suspend_blocks_retry", func(t *testing.T) {
		var traffic fallbackTraffic
		tunnelSrv, _ := startHTTP2DoHUpstream(t, func(w http.ResponseWriter, _ *http.Request, q *dns.Msg) {
			traffic.record("tunnel")
			writeDoHReply(t, w, q, "192.0.2.82")
		})
		directSrv, u := startHTTP2DoHUpstream(t, func(w http.ResponseWriter, _ *http.Request, q *dns.Msg) {
			traffic.record("direct")
			writeDoHReply(t, w, q, "192.0.2.83")
		})
		udpUpstream := startUDPTCPUpstream(t, func(network string, q *dns.Msg) *dns.Msg {
			traffic.record(network)
			return makeAReply(q, "192.0.2.84")
		})

		gate := &Admission{}
		gate.Resume()
		var tunnelDials atomic.Int32
		var firstConn atomic.Pointer[staleWriteConn]
		s := New(Config{
			Admission:        gate,
			Upstreams:        []model.Upstream{u},
			Bootstrap:        map[string]string{u.Host: "127.0.0.1"},
			RequireBootstrap: true,
			TLSRoots:         directSrv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
			Timeout:          time.Second,
			Route:            "connection:fixture",
			DirectFallback:   true,
			UDPFallback:      netip.AddrPortFrom(netip.MustParseAddr(udpUpstream.Host), udpUpstream.Port),
			OnUDPFallback:    func() { traffic.record("attempt") },
			OnRoute:          func(route string) { traffic.record("route:" + route) },
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				raw, err := (&net.Dialer{}).DialContext(ctx, network, tunnelSrv.Listener.Addr().String())
				if err != nil {
					return nil, err
				}
				if tunnelDials.Add(1) == 1 {
					wrapped := &staleWriteConn{
						Conn:     raw,
						writeErr: &net.OpError{Op: "write", Net: "tcp", Err: net.ErrClosed},
					}
					firstConn.Store(wrapped)
					return wrapped, nil
				}
				return raw, nil
			},
		})
		defer s.CloseIdle()

		resp := s.Resolve(context.Background(), fallbackQuestion("warm"))
		checkFallbackIP(t, resp, "192.0.2.82")
		traffic.check(t, "tunnel", "route:connection:fixture")

		conn1 := firstConn.Load()
		conn1.onWrite = gate.Suspend
		conn1.failWrite.Store(true)

		resp = s.Resolve(context.Background(), fallbackQuestion("suspended"))
		if resp.Rcode != dns.RcodeServerFailure {
			t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
		}
		if conn1.writeErrors.Load() == 0 {
			t.Fatal("expected stale tunnel connection to fail on write")
		}
		if tunnelDials.Load() != 1 {
			t.Fatalf("tunnelDials = %d, want 1 (admission suspension must suppress stale retry)", tunnelDials.Load())
		}
		traffic.check(t)
	})
}
