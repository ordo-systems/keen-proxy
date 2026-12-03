package daemon

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestScopedDNSDialPinsGenerationAcrossTCPFallback(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	ln, err := net.Listen("tcp4", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		r.Truncated = w.RemoteAddr().Network() == "udp"
		if err := w.WriteMsg(r); err != nil {
			t.Error(err)
		}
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
			t.Fatalf("start test resolver: %v", err)
		}
		t.Cleanup(func() { _ = fixture.Shutdown() })
	}

	var d Daemon
	const tag = "scoped-dns"
	raw := []byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"scoped-dns"}]}`)
	if _, err := d.eng.Apply(raw); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.eng.Close() })
	old := d.eng.Generation()
	type generationKey struct{}
	dial := d.scopedDNSDial(tag, func(ctx context.Context) engine.Generation {
		generation, _ := ctx.Value(generationKey{}).(engine.Generation)
		return generation
	})
	tcpDials := 0
	resolver := dnsfront.New(dnsfront.Config{
		Upstreams: []model.Upstream{{Kind: model.UpstreamUDP, Host: "127.0.0.1", Port: uint16(pc.LocalAddr().(*net.UDPAddr).Port)}},
		Timeout:   time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network == "tcp" {
				tcpDials++
				if tcpDials == 1 {
					// Simulate core replacement after UDP returned a truncated answer.
					if restarted, err := d.eng.ApplyCtx(engine.WithForcedRestart(ctx), raw); err != nil || !restarted {
						t.Fatalf("replace test core: restarted=%v, err=%v", restarted, err)
					}
				}
			}
			return dial(ctx, network, address)
		},
	})
	t.Cleanup(resolver.CloseIdle)
	query := new(dns.Msg).SetQuestion("scoped.example.", dns.TypeA)
	if resp, _ := resolver.ResolveRaw(context.WithValue(t.Context(), generationKey{}, old), query); tcpDials != 1 || resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("stale query used the replacement core: response=%v, TCP dials=%d", resp, tcpDials)
	}
	if resp, _ := resolver.ResolveRaw(context.WithValue(t.Context(), generationKey{}, d.eng.Generation()), query); tcpDials != 2 || resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("fresh query did not use the running core: response=%v, TCP dials=%d", resp, tcpDials)
	}
}
