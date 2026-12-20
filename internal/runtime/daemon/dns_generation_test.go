package daemon

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// listenDNSPair binds UDP and TCP on one loopback port. The kernel allocates
// ephemeral ports per transport, so a UDP port can already be taken on TCP;
// such collisions are retried with a fresh UDP port.
func listenDNSPair(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	const attempts = 8
	for attempt := 1; ; attempt++ {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		ln, err := net.Listen("tcp4", pc.LocalAddr().String())
		if err == nil {
			return pc, ln
		}
		_ = pc.Close()
		if attempt == attempts || !errors.Is(err, syscall.EADDRINUSE) {
			require.NoError(t, err, "bind DNS fixture on both transports")
		}
	}
}

func TestScopedDNSDialPinsGenerationAcrossTCPFallback(t *testing.T) {
	pc, ln := listenDNSPair(t)
	t.Cleanup(func() { _ = pc.Close() })
	t.Cleanup(func() { _ = ln.Close() })
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		r.Truncated = w.RemoteAddr().Network() == "udp"
		assert.NoError(t, w.WriteMsg(r))
	})
	for _, fixture := range []*dns.Server{{PacketConn: pc}, {Listener: ln}} {
		started := make(chan struct{})
		done := make(chan error, 1)
		fixture.Handler = handler
		fixture.NotifyStartedFunc = func() { close(started) }
		go func() { done <- fixture.ActivateAndServe() }()
		select {
		case <-started:
		case err := <-done:
			require.FailNowf(t, "start test resolver", "%v", err)
		}
		t.Cleanup(func() { _ = fixture.Shutdown() })
	}

	var d Daemon
	const tag = "scoped-dns"
	raw := []byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"scoped-dns"}]}`)
	_, err := d.eng.Apply(raw)
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.eng.Close() })
	old := d.eng.Generation()
	type generationKey struct{}
	dial := d.scopedDNSDial(tag, func(ctx context.Context) engine.Generation {
		generation, _ := ctx.Value(generationKey{}).(engine.Generation)
		return generation
	}, nil)
	tcpDials := 0
	resolver := dnsfront.New(dnsfront.Config{
		Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: "127.0.0.1", Port: uint16(pc.LocalAddr().(*net.UDPAddr).Port)}},
		Timeout:   time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network == "tcp" {
				tcpDials++
				if tcpDials == 1 {
					// Simulate core replacement after UDP returned a truncated answer.
					restarted, err := d.eng.ApplyCtx(engine.WithForcedRestart(ctx), raw)
					require.NoError(t, err, "replace test core")
					require.True(t, restarted, "replace test core")
				}
			}
			return dial(ctx, network, address)
		},
	})
	t.Cleanup(resolver.CloseIdle)
	query := new(dns.Msg).SetQuestion("scoped.example.", dns.TypeA)
	resp, _ := resolver.ResolveRaw(context.WithValue(t.Context(), generationKey{}, old), query)
	require.Equal(t, 1, tcpDials, "stale query used the replacement core: response=%v", resp)
	require.Equal(t, dns.RcodeServerFailure, resp.Rcode, "stale query used the replacement core: response=%v", resp)
	resp, _ = resolver.ResolveRaw(context.WithValue(t.Context(), generationKey{}, d.eng.Generation()), query)
	require.Equal(t, 2, tcpDials, "fresh query did not use the running core: response=%v", resp)
	require.Equal(t, dns.RcodeSuccess, resp.Rcode, "fresh query did not use the running core: response=%v", resp)
}
