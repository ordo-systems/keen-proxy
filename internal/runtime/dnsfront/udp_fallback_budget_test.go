package dnsfront

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

type fallbackSocketEvent struct {
	stage string
	at    time.Time
}

func TestUDPFallbackSocketBudget(t *testing.T) {
	const udpIP, directIP, tunnelIP = "192.0.2.33", "192.0.2.22", "192.0.2.11"
	for _, protocol := range []string{"doh", "dot"} {
		for _, directHealthy := range []bool{false, true} {
			scenario := "all-silent"
			if directHealthy {
				scenario = "direct-healthy"
			}
			t.Run(protocol+"/"+scenario, func(t *testing.T) {
				t.Parallel()
				verifyNoSlide := protocol == "doh" && !directHealthy
				events := make(chan fallbackSocketEvent, 16)
				record := func(stage string) {
					select {
					case events <- fallbackSocketEvent{stage, time.Now()}:
					case <-t.Context().Done():
					}
				}
				var recoveredTunnel atomic.Int32
				tunnelAddrs := make(map[string]string)
				var cfg Config
				for i := int32(1); i <= 2; i++ {
					tunnel, _ := startFallbackBudgetUpstream(t, protocol, func(q *dns.Msg) *dns.Msg {
						record(fmt.Sprintf("tunnel%d", i))
						if recoveredTunnel.Load() == i {
							// Recovery must still win before cooldown expiry at this latency.
							time.Sleep(400 * time.Millisecond)
							return makeAReply(q, tunnelIP)
						}
						return nil
					})
					direct, roots := startFallbackBudgetUpstream(t, protocol, func(q *dns.Msg) *dns.Msg {
						record(fmt.Sprintf("direct%d", i))
						if directHealthy {
							time.Sleep(400 * time.Millisecond)
							return makeAReply(q, directIP)
						}
						return nil
					})
					cfg.Upstreams = append(cfg.Upstreams, direct)
					cfg.TLSRoots = roots // All TLS fixtures use the same httptest certificate.
					tunnelAddrs[fallbackLoopback(direct).String()] = fallbackLoopback(tunnel).String()
				}
				udp := startUDPTCPUpstream(t, func(network string, q *dns.Msg) *dns.Msg {
					record(network)
					return makeAReply(q, udpIP)
				})
				cfg.Bootstrap = map[string]string{cfg.Upstreams[0].Host: "127.0.0.1"}
				cfg.RequireBootstrap = true
				cfg.Timeout = 5 * time.Second // Production dnsConfig timeout.
				cfg.Route = "connection:fixture"
				cfg.DirectFallback = true
				cfg.UDPFallback = fallbackLoopback(udp)
				cfg.OnRoute = func(string) { record("resolved") }
				cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, tunnelAddrs[addr])
				}
				var admission Admission
				admission.Resume()
				cfg.Admission = &admission
				s := startServer(t, cfg)

				wantIP := udpIP
				wantTraffic := []string{"tunnel1", "tunnel2", "direct1", "direct2", "udp"}
				minFirstUDP := 2900 * time.Millisecond
				if directHealthy {
					wantIP = directIP
					wantTraffic = []string{"tunnel1", "tunnel2", "direct1"}
					minFirstUDP = 0
				}
				checkFallbackSocketRound(t, s.Addr(), "cold", 4*time.Second, events, wantIP, wantTraffic, minFirstUDP)
				first := s.ups[0]
				var before [2]time.Time
				if verifyNoSlide {
					first.mu.Lock()
					before = first.clientDownUntil
					first.mu.Unlock()
					now := time.Now()
					assert.True(t, before[0].After(now), "cold failures did not start cooldown on both routes: %v", before)
					assert.True(t, before[1].After(now), "cold failures did not start cooldown on both routes: %v", before)
				}
				// Cooldown never suppresses a current encrypted attempt.
				checkFallbackSocketRound(t, s.Addr(), "cooldown", 4*time.Second, events, wantIP, wantTraffic, minFirstUDP)
				if verifyNoSlide {
					first.mu.Lock()
					after := first.clientDownUntil
					first.mu.Unlock()
					assert.Equal(t, before, after, "cooled retries changed the expiry")
				}
				if directHealthy {
					recoveredTunnel.Store(2)
					checkFallbackSocketRound(t, s.Addr(), "recovered", 4*time.Second, events, tunnelIP, []string{"tunnel1", "tunnel2"}, 0)
					// The next query must try the recovered endpoint before the still-cooled first endpoint.
					checkFallbackSocketRound(t, s.Addr(), "healthy-first", 4*time.Second, events, tunnelIP, []string{"tunnel2"}, 0)
					// Once the first endpoint's cooldown expires, configuration order wins again.
					first.mu.Lock()
					first.clientDownUntil[0] = time.Now().Add(-time.Second)
					first.mu.Unlock()
				}
				recoveredTunnel.Store(1)
				checkFallbackSocketRound(t, s.Addr(), "first-endpoint-recovered", 4*time.Second, events, tunnelIP, []string{"tunnel1"}, 0)
			})
		}
	}
}

func TestUDPFallbackSocketBudgetWarnsOnTerminalUDPTimeout(t *testing.T) {
	traffic := new(fallbackTraffic)
	cfg := udpFallbackFixture(t, traffic, func(string, *dns.Msg) *dns.Msg {
		// Leave less time than the UDP client's own read timeout so the 4s
		// query budget, not the UDP transport's default, ends the exchange.
		time.Sleep(1350 * time.Millisecond)
		return nil
	}, func(*dns.Msg) *dns.Msg { return nil })
	cfg.Timeout = 5 * time.Second
	var logs bytes.Buffer
	cfg.Log = slog.New(slog.NewTextHandler(&logs, nil))
	s := New(cfg)
	t.Cleanup(s.CloseIdle)

	start := time.Now()
	resp := s.Resolve(t.Context(), fallbackQuestion("silent-udp"))
	elapsed := time.Since(start)
	t.Logf("silent UDP: client=%s, warning=%s", elapsed.Round(time.Millisecond), strings.TrimSpace(logs.String()))
	traffic.check(t, "tunnel", "direct", "attempt", "udp")
	assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "want SERVFAIL after UDP timeout, got %v", resp)
	assert.GreaterOrEqual(t, elapsed, 4*time.Second, "silent UDP returned after %s, want the 4s query budget", elapsed)
	assert.Less(t, elapsed, 4500*time.Millisecond, "silent UDP returned after %s, want the 4s query budget", elapsed)
	got := logs.String()
	assert.Contains(t, got, "level=WARN", "missing UDP timeout warning")
	assert.Contains(t, got, "reason=timeout", "missing UDP timeout warning")
}

func fallbackLoopback(u model.Upstream) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), u.Port)
}

// A silent resolver receives the actual encrypted DNS question but sends no reply.
func startFallbackBudgetUpstream(t *testing.T, protocol string, handle func(*dns.Msg) *dns.Msg) (model.Upstream, *x509.CertPool) {
	t.Helper()
	if protocol == "dot" {
		return startDoTUpstream(t, handle)
	}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err != nil || q.Unpack(raw) != nil || len(q.Question) != 1 {
			assert.Fail(t, "DoH resolver did not receive a DNS question")
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		resp := handle(q)
		if resp == nil {
			select {
			case <-r.Context().Done():
			case <-t.Context().Done():
			}
			return
		}
		wire, err := resp.Pack()
		if !assert.NoError(t, err) {
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	t.Cleanup(s.Close)
	u, err := model.ParseUpstream("https://" + s.Listener.Addr().String() + "/dns-query")
	require.NoError(t, err)
	return u, s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
}

// Observe the resolver after a client timeout without extending the client's
// socket deadline. The route callback delimits its traffic but does not count
// as evidence of a UDP packet; only the resolver receiving a datagram does.
func checkFallbackSocketRound(t *testing.T, addr, name string, maxLatency time.Duration, events <-chan fallbackSocketEvent, wantIP string, wantTraffic []string, minFirstUDP time.Duration) {
	t.Helper()
	client := &dns.Client{Net: "udp"}
	conn, err := client.Dial(addr)
	require.NoError(t, err)
	defer conn.Close()
	q := fallbackQuestion(name)
	start := time.Now()
	require.NoError(t, conn.SetDeadline(start.Add(5*time.Second)))
	require.NoError(t, conn.WriteMsg(q))
	resp, err := conn.ReadMsg()
	elapsed := time.Since(start)
	var traffic []string
	counts := make(map[string]int)
	var firstUDP string
	var diagnosticDeadline <-chan time.Time
	if err != nil {
		observe := time.NewTimer(time.Until(start.Add(25 * time.Second)))
		defer observe.Stop()
		diagnosticDeadline = observe.C
	}
	var noResolution bool
collect:
	for err != nil || len(events) > 0 {
		select {
		case e := <-events:
			if e.stage == "resolved" {
				break collect
			}
			traffic = append(traffic, e.stage)
			counts[e.stage]++
			if e.stage == "udp" && firstUDP == "" {
				arrival := e.at.Sub(start)
				if minFirstUDP > 0 {
					assert.GreaterOrEqual(t, arrival, minFirstUDP, "%s: first UDP reached resolver at %s, want >= %s", name, arrival, minFirstUDP)
				}
				firstUDP = arrival.Round(time.Millisecond).String()
			}
		case <-diagnosticDeadline:
			noResolution = true
			break collect
		}
	}
	if firstUDP == "" {
		firstUDP = "none"
	}
	t.Logf("%s: client=%s (%v); first UDP=%s; traffic=%v; counts=%v", name, elapsed.Round(time.Millisecond), err, firstUDP, traffic, counts)
	assert.Equal(t, wantTraffic, traffic, "%s: traffic", name)
	require.False(t, noResolution, "%s: no upstream result within the observation window after client error: %v", name, err)
	if !assert.NoError(t, err, "%s: query did not answer within the 5s client socket deadline", name) {
		return
	}
	assert.Less(t, elapsed, maxLatency, "%s: client answer took %s, want < %s", name, elapsed, maxLatency)
	assert.Equal(t, q.Id, resp.Id, "%s: response ID", name)
	checkFallbackIP(t, resp, wantIP)
}
