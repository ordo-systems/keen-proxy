package dnsfront

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
)

func TestUDPFallbackManyMixedFailures(t *testing.T) {
	const udpIP = "192.0.2.33"
	for _, protocol := range []string{"doh", "dot"} {
		t.Run(protocol, func(t *testing.T) {
			var mu sync.Mutex
			events := make(map[string][]fallbackSocketEvent)
			record := func(q *dns.Msg, stage string) {
				mu.Lock()
				defer mu.Unlock()
				name := q.Question[0].Name
				events[name] = append(events[name], fallbackSocketEvent{stage, time.Now()})
			}
			encrypted := func(leg string, endpoint int) func(*dns.Msg) *dns.Msg {
				stage := fmt.Sprintf("%s%d", leg, endpoint)
				return func(q *dns.Msg) *dns.Msg {
					record(q, stage)
					if endpoint == 1 {
						return nil
					}
					resp := makeAReply(q, "192.0.2.11")
					resp.Question[0].Name = "different.test."
					return resp
				}
			}

			tunnelAddrs := make(map[string]string)
			cfg := Config{
				Timeout:          5 * time.Second,
				Bootstrap:        make(map[string]string),
				RequireBootstrap: true,
				Route:            "connection:fixture",
				DirectFallback:   true,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, tunnelAddrs[addr])
				},
			}
			for i := 1; i <= 3; i++ {
				tunnel, _ := startFallbackBudgetUpstream(t, protocol, encrypted("tunnel", i))
				direct, roots := startFallbackBudgetUpstream(t, protocol, encrypted("direct", i))
				cfg.Upstreams = append(cfg.Upstreams, direct)
				cfg.TLSRoots = roots // All TLS fixtures use the same httptest certificate.
				cfg.Bootstrap[direct.Host] = "127.0.0.1"
				tunnelAddrs[fallbackLoopback(direct).String()] = fallbackLoopback(tunnel).String()
			}
			cfg.UDPFallback = fallbackLoopback(startUDPTCPUpstream(t, func(network string, q *dns.Msg) *dns.Msg {
				record(q, network)
				return makeAReply(q, udpIP)
			}))
			var admission Admission
			admission.Resume()
			cfg.Admission = &admission
			s := startServer(t, cfg)

			want := []string{"tunnel1", "tunnel2", "tunnel3", "direct1", "direct2", "direct3", "udp"}
			var cold [3][2]time.Time
			client := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
			for i := 1; i <= 5; i++ {
				q := fallbackQuestion(fmt.Sprintf("mixed-%d", i))
				start := time.Now()
				resp, _, err := client.Exchange(q, s.Addr())
				elapsed := time.Since(start)
				mu.Lock()
				observed := slices.Clone(events[q.Question[0].Name])
				mu.Unlock()
				var traffic []string
				var arrivals []time.Duration
				for _, e := range observed {
					traffic = append(traffic, e.stage)
					arrivals = append(arrivals, e.at.Sub(start).Round(time.Millisecond))
				}
				t.Logf("query %d: client=%s (%v); traffic=%v; arrivals=%v", i, elapsed.Round(time.Millisecond), err, traffic, arrivals)
				if assert.Equal(t, want, traffic, "query %d: traffic", i) {
					assert.GreaterOrEqual(t, observed[1].at.Sub(observed[0].at), 650*time.Millisecond, "query %d: an encrypted attempt did not wait for the preceding silent resolver", i)
					assert.GreaterOrEqual(t, observed[4].at.Sub(observed[3].at), 650*time.Millisecond, "query %d: an encrypted attempt did not wait for the preceding silent resolver", i)
				}
				if assert.NoError(t, err, "query %d: missing DNS reply", i) && assert.NotNil(t, resp, "query %d: missing DNS reply", i) {
					checkFallbackIP(t, resp, udpIP)
				}
				assert.Less(t, elapsed, 4*time.Second, "query %d: client answer took %s, want < 4s", i, elapsed)

				for endpoint, u := range s.ups {
					u.mu.Lock()
					until := u.clientDownUntil
					u.mu.Unlock()
					if i == 1 {
						cold[endpoint] = until
					}
					for leg, deadline := range until {
						assert.True(t, deadline.After(time.Now()), "query %d: endpoint %d leg %d is not in cooldown", i, endpoint+1, leg)
						assert.Equal(t, cold[endpoint][leg], deadline, "query %d: endpoint %d leg %d changed cooldown expiry", i, endpoint+1, leg)
					}
				}
			}
		})
	}
}
