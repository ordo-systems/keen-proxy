package dnsfront

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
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
				{"clipped-direct-fast", fastFailure, clippedLastFast, "", size, size},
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
				if tc.name == "clipped-direct-fast" && (protocol != "doh" || size != 4) {
					continue
				}
				t.Run(fmt.Sprintf("%s/%d/%s", protocol, size, tc.name), func(t *testing.T) {
					t.Parallel()
					fixtures <- struct{}{}
					t.Cleanup(func() { <-fixtures }) // Release after the listeners close.
					started := make(chan struct{})
					var first sync.Once
					var mu sync.Mutex
					var events []fallbackSocketEvent
					record := func(stage string) {
						mu.Lock()
						events = append(events, fallbackSocketEvent{stage, time.Now()})
						mu.Unlock()
						first.Do(func() { close(started) })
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
							case clippedLast, clippedLastFast, fastFailure:
								if m == clippedLast && i == size-1 {
									return nil
								}
								if m != fastFailure && i < 2 {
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
					cfg := Config{
						Bootstrap:        make(map[string]string),
						RequireBootstrap: true,
						Timeout:          5 * time.Second,
						Route:            "connection:fixture",
						DirectFallback:   true,
						DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
							return (&net.Dialer{}).DialContext(ctx, network, tunnelAddrs[addr])
						},
					}
					for i := range size {
						tunnel, _ := startFallbackBudgetUpstream(t, protocol, handle("tunnel", i, tc.tunnel, tunnelIP))
						direct, roots := startFallbackBudgetUpstream(t, protocol, handle("direct", i, tc.direct, directIP))
						cfg.Upstreams = append(cfg.Upstreams, direct)
						cfg.TLSRoots = roots // All TLS fixtures use the same httptest certificate.
						cfg.Bootstrap[direct.Host] = "127.0.0.1"
						tunnelAddrs[fallbackLoopback(direct).String()] = fallbackLoopback(tunnel).String()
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
					if tc.name == "caller-canceled" {
						ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
						defer cancel()
						result := make(chan *dns.Msg, 1)
						go func() { result <- s.Resolve(ctx, q) }()
						select {
						case <-started:
							cancel()
						case <-ctx.Done():
							t.Fatal("cancellation test never reached an encrypted resolver")
						}
						select {
						case resp = <-result:
						case <-time.After(time.Second):
							t.Error("canceled caller did not get a prompt response")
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
						} else if sawDirect && strings.HasPrefix(e.stage, "tunnel") {
							t.Errorf("tunnel request %s arrived after a direct request", e.stage)
						}
						if e.stage == "udp" && firstUDP == "none" {
							firstUDP = e.at.Sub(start).Round(time.Millisecond).String()
						}
					}
					checkLeg := func(leg string, want int) {
						got := 0
						for i := 1; i <= size; i++ {
							n := counts[fmt.Sprintf("%s%d", leg, i)]
							if n > 1 {
								t.Errorf("%s endpoint %d received %d queries, want at most one", leg, i, n)
							}
							got += n
						}
						switch want {
						case incomplete:
							if got == 0 || got >= size {
								t.Errorf("%s requests = %d, want some but fewer than %d", leg, got, size)
							}
						case some:
							if got == 0 {
								t.Errorf("%s received no requests", leg)
							}
						default:
							if got != want {
								t.Errorf("%s requests = %d, want %d", leg, got, want)
							}
						}
					}
					t.Logf("client=%s (%v); first UDP=%s; traffic=%v; counts=%v", elapsed.Round(time.Millisecond), err, firstUDP, traffic, counts)
					checkLeg("tunnel", tc.tunnelN)
					checkLeg("direct", tc.directN)
					if tc.wantIP == udpIP {
						if counts["udp"] != 1 || traffic[len(traffic)-1] != "udp" {
							t.Errorf("want one UDP request after all encrypted requests, got %v", traffic)
						}
					} else if counts["udp"] != 0 {
						t.Errorf("want no plaintext UDP requests, got %d", counts["udp"])
					}
					if counts["tcp"] != 0 {
						t.Errorf("want no plaintext TCP requests, got %d", counts["tcp"])
					}
					if err != nil || resp == nil {
						t.Fatalf("no client DNS response: %v", err)
					}
					if elapsed >= 4*time.Second {
						t.Errorf("client answer took %s, want < 4s", elapsed)
					}
					if resp.Id != q.Id {
						t.Errorf("response ID=%d, want %d", resp.Id, q.Id)
					}
					if tc.wantIP != "" {
						checkFallbackIP(t, resp, tc.wantIP)
					} else if resp.Rcode != dns.RcodeServerFailure || len(resp.Answer) != 0 {
						t.Errorf("want SERVFAIL without an answer, got %v", resp)
					}
				})
			}
		}
	}
}
