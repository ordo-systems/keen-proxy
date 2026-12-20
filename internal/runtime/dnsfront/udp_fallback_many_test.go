package dnsfront

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUDPFallbackManyUpstreams(t *testing.T) {
	const tunnelIP, directIP, udpIP = "192.0.2.11", "192.0.2.22", "192.0.2.33"
	type mode int
	const (
		silent mode = iota
		delayedAnswer
		slowAnswer
		fastAnswer
		fastFailure
		clippedLast
		clippedLastFast
		clippedLastValid
		clippedLastSetup
		clippedLastNetTimeout
		clippedLastLateError
	)
	const incomplete, some = -1, -2
	fixtures := make(chan struct{}, 4) // Each case opens several TLS listeners.
	for _, protocol := range []string{"doh", "dot"} {
		for _, size := range []int{3, 4, 6} {
			// A count of size means every endpoint must receive a request.
			for _, tc := range []struct {
				name             string
				tunnel, direct   mode
				wantIP           string
				tunnelN, directN int
			}{
				{"delayed-tunnel", delayedAnswer, silent, tunnelIP, 1, 0},
				{"delayed-direct", silent, delayedAnswer, directIP, incomplete, 1},
				{"fast-direct-control", slowAnswer, fastAnswer, directIP, some, 1},
				{"incomplete-tunnel", silent, fastFailure, "", incomplete, size},
				{"clipped-direct", fastFailure, clippedLast, "", size, size},
				{"clipped-direct-fast", fastFailure, clippedLastFast, udpIP, size, size},
				{"clipped-direct-valid", fastFailure, clippedLastValid, directIP, size, size},
				{"clipped-direct-canceled", fastFailure, clippedLast, "", size, size},
				{"clipped-setup", clippedLastSetup, clippedLastSetup, "", size - 1, size - 1},
				{"clipped-tunnel-net-timeout", clippedLastNetTimeout, fastFailure, "", size - 1, size},
				{"clipped-tunnel-late-error", clippedLastLateError, fastFailure, "", size - 1, size},
				{"both-silent", silent, silent, "", incomplete, incomplete},
				{"all-fail-fast", fastFailure, fastFailure, udpIP, size, size},
				{"caller-canceled", silent, silent, "", 1, 0},
			} {
				if size == 3 && (protocol != "doh" || tc.name != "delayed-tunnel") {
					continue // Only one case probes the three-upstream boundary.
				}
				if tc.name == "caller-canceled" && size != 6 {
					continue
				}
				if tc.tunnel == clippedLastLateError {
					if protocol != "dot" || size != 4 {
						continue
					}
				} else if strings.HasPrefix(tc.name, "clipped-") && tc.name != "clipped-direct" && (protocol != "doh" || size != 4) {
					continue
				}
				t.Run(fmt.Sprintf("%s/%d/%s", protocol, size, tc.name), func(t *testing.T) {
					t.Parallel()
					fixtures <- struct{}{}
					t.Cleanup(func() { <-fixtures }) // Release after the listeners close.
					cancelReady := make(chan struct{})
					cancelAt := ""
					switch tc.name {
					case "caller-canceled":
						cancelAt = "tunnel1"
					case "clipped-direct-canceled":
						cancelAt = fmt.Sprintf("direct%d", size)
					}
					var first sync.Once
					var mu sync.Mutex
					var events []fallbackSocketEvent
					record := func(stage string) {
						mu.Lock()
						events = append(events, fallbackSocketEvent{stage, time.Now()})
						mu.Unlock()
						if stage == cancelAt {
							first.Do(func() { close(cancelReady) })
						}
					}
					handle := func(leg string, i int, m mode, ip string) func(*dns.Msg) *dns.Msg {
						return func(q *dns.Msg) *dns.Msg {
							record(fmt.Sprintf("%s%d", leg, i+1))
							switch m {
							case silent:
								return nil
							case delayedAnswer:
								if i != 0 {
									return nil
								}
								delay := 400 * time.Millisecond
								if size == 3 {
									delay = 575 * time.Millisecond
								}
								time.Sleep(delay)
							case slowAnswer:
								time.Sleep(900 * time.Millisecond)
							case fastAnswer:
							case clippedLast, clippedLastFast, clippedLastValid, clippedLastSetup, clippedLastNetTimeout, clippedLastLateError, fastFailure:
								if i == size-1 {
									switch m {
									case clippedLast:
										return nil
									case clippedLastValid:
										return makeAReply(q, ip)
									}
								}
								if m == clippedLastLateError {
									if i == 0 {
										return nil // Let a full slot elapse on the real TLS socket.
									}
								} else if m != fastFailure && i < 2 {
									// Leave time to reach the last server, but less than one full slot.
									time.Sleep(500 * time.Millisecond)
								}
								// A non-matching response fails the exchange
								// after a real TLS handshake and DNS request on either protocol.
								resp := makeAReply(q, ip)
								resp.Question[0].Name = "different.test."
								return resp
							}
							return makeAReply(q, ip)
						}
					}
					tunnelAddrs := make(map[string]string, size)
					var lastAddr string
					cfg := Config{
						Bootstrap:        make(map[string]string),
						RequireBootstrap: true,
						Timeout:          5 * time.Second,
						Route:            "connection:fixture",
						DirectFallback:   true,
						DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
							if addr == lastAddr {
								switch tc.tunnel {
								case clippedLastNetTimeout:
									record("tunnel-last-dial")
									assert.NoError(t, ctx.Err(), "fixture timeout occurred after the attempt expired")
									return nil, &net.OpError{Op: "dial", Net: network, Err: os.ErrDeadlineExceeded}
								case clippedLastLateError:
									deadline, ok := ctx.Deadline()
									remaining := time.Until(deadline)
									if !ok || remaining <= 0 || remaining >= 750*time.Millisecond || ctx.Err() != nil {
										assert.Failf(t, "shortened slot", "expected a live, shortened slot for the last tunnel dial, remaining=%s, err=%v", remaining, ctx.Err())
										return nil, errors.New("fixture did not reach a shortened slot")
									}
									<-ctx.Done()
									assert.True(t, ctx.Err() == context.DeadlineExceeded, "expected the shortened deadline to pass before returning a dial error: %v", ctx.Err())
									assert.False(t, time.Now().Before(deadline), "expected the shortened deadline to pass before returning a dial error")
									record("tunnel-last-dial")
									t.Logf("last tunnel dial: remaining at entry=%s, context at error=%v", remaining.Round(time.Millisecond), ctx.Err())
									// A synchronous DoT dial can return a non-timeout error after expiry.
									return nil, errors.New("fixture tunnel dial failed after the leg deadline")
								}
							}
							return (&net.Dialer{}).DialContext(ctx, network, tunnelAddrs[addr])
						},
					}
					for i := range size {
						tunnel, _ := startFallbackBudgetUpstream(t, protocol, handle("tunnel", i, tc.tunnel, tunnelIP))
						direct, roots := startFallbackBudgetUpstream(t, protocol, handle("direct", i, tc.direct, directIP))
						cfg.Upstreams = append(cfg.Upstreams, direct)
						cfg.TLSRoots = roots // All TLS fixtures use the same httptest certificate.
						cfg.Bootstrap[direct.Host] = "127.0.0.1"
						lastAddr = fallbackLoopback(direct).String()
						tunnelAddrs[lastAddr] = fallbackLoopback(tunnel).String()
					}
					if tc.direct == clippedLastSetup {
						cfg.Upstreams[size-1].Path = "relative%path"
					}
					cfg.UDPFallback = fallbackLoopback(startUDPTCPUpstream(t, func(network string, q *dns.Msg) *dns.Msg {
						record(network)
						return makeAReply(q, udpIP)
					}))
					var admission Admission
					admission.Resume()
					cfg.Admission = &admission
					s := startServer(t, cfg)

					q := fallbackQuestion("many")
					start := time.Now()
					var resp *dns.Msg
					var err error
					if cancelAt != "" {
						ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
						defer cancel()
						result := make(chan *dns.Msg, 1)
						go func() { result <- s.Resolve(ctx, q) }()
						select {
						case <-cancelReady:
							cancel()
						case <-ctx.Done():
							require.Fail(t, "cancellation test never reached an encrypted resolver")
						}
						select {
						case resp = <-result:
						case <-time.After(time.Second):
							assert.Fail(t, "canceled caller did not get a prompt response")
						}
					} else {
						client := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
						resp, _, err = client.Exchange(q, s.Addr())
					}
					elapsed := time.Since(start)
					mu.Lock()
					observed := append([]fallbackSocketEvent(nil), events...)
					mu.Unlock()
					counts := make(map[string]int)
					var traffic []string
					firstUDP := "none"
					var sawDirect bool
					for _, e := range observed {
						counts[e.stage]++
						traffic = append(traffic, e.stage)
						if strings.HasPrefix(e.stage, "direct") {
							sawDirect = true
						} else if sawDirect {
							assert.False(t, strings.HasPrefix(e.stage, "tunnel"), "tunnel request %s arrived after a direct request", e.stage)
						}
						if e.stage == "udp" && firstUDP == "none" {
							firstUDP = e.at.Sub(start).Round(time.Millisecond).String()
						}
					}
					checkLeg := func(leg string, want int) {
						got := 0
						for i := 1; i <= size; i++ {
							n := counts[fmt.Sprintf("%s%d", leg, i)]
							assert.LessOrEqual(t, n, 1, "%s endpoint %d received %d queries, want at most one", leg, i, n)
							got += n
						}
						switch want {
						case incomplete:
							assert.Positive(t, got, "%s requests = %d, want some but fewer than %d", leg, got, size)
							assert.Less(t, got, size, "%s requests = %d, want some but fewer than %d", leg, got, size)
						case some:
							assert.Positive(t, got, "%s received no requests", leg)
						default:
							assert.Equal(t, want, got, "%s requests", leg)
						}
					}
					t.Logf("client=%s (%v); first UDP=%s; traffic=%v; counts=%v", elapsed.Round(time.Millisecond), err, firstUDP, traffic, counts)
					checkLeg("tunnel", tc.tunnelN)
					checkLeg("direct", tc.directN)
					if tc.tunnel == clippedLastNetTimeout || tc.tunnel == clippedLastLateError {
						assert.Equal(t, 1, counts["tunnel-last-dial"], "want one failed last tunnel dial, got %v", traffic)
					}
					if strings.HasPrefix(tc.name, "clipped-") {
						last := s.ups[size-1]
						last.mu.Lock()
						until := last.clientDownUntil
						last.mu.Unlock()
						for leg, m := range []mode{tc.tunnel, tc.direct} {
							if m != fastFailure {
								wantCooldown := m == clippedLastFast
								assert.Equal(t, wantCooldown, until[leg].After(time.Now()), "last endpoint leg %d in cooldown", leg)
							}
						}
					}
					if tc.wantIP == udpIP {
						if assert.Equal(t, 1, counts["udp"], "want one UDP request after all encrypted requests, got %v", traffic) &&
							assert.NotEmpty(t, traffic, "want one UDP request after all encrypted requests") {
							assert.Equal(t, "udp", traffic[len(traffic)-1], "want one UDP request after all encrypted requests, got %v", traffic)
						}
					} else {
						assert.Zero(t, counts["udp"], "want no plaintext UDP requests")
					}
					assert.Zero(t, counts["tcp"], "want no plaintext TCP requests")
					require.NoError(t, err, "no client DNS response")
					require.NotNil(t, resp, "no client DNS response")
					assert.Less(t, elapsed, 4*time.Second, "client answer took %s, want < 4s", elapsed)
					assert.Equal(t, q.Id, resp.Id, "response ID")
					if tc.wantIP != "" {
						checkFallbackIP(t, resp, tc.wantIP)
					} else {
						assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "want SERVFAIL without an answer, got %v", resp)
						assert.Empty(t, resp.Answer, "want SERVFAIL without an answer, got %v", resp)
					}
				})
			}
		}
	}
}
