package daemon

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func TestFakeIPResolutionGuard(t *testing.T) {
	const name = "recovery.invalid."
	ip := netip.MustParseAddr("192.0.2.71")
	peer := netip.MustParseAddrPort("198.51.100.12:12401")
	upstream := model.Upstream{Kind: model.UpstreamUDP, Host: "192.0.2.53", Port: 53}
	for _, tt := range []struct {
		name                               string
		inactive, protected, replace, peer bool
		wantErr                            string
		wantDial                           int
	}{
		{name: "inactive policy", inactive: true, wantErr: "FakeIP DNS policy is not active"},
		{name: "stable policy", wantDial: 1},
		{name: "protected destination", protected: true, wantDial: 1, wantErr: "FakeIP destination has no eligible IPv4 answer"},
		{name: "replaced during resolution", replace: true, wantDial: 1, wantErr: "FakeIP DNS policy changed during resolution"},
		{name: "metadata identifies blocked peer", peer: true, wantErr: "FakeIP real resolution failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// A zero generation requires no running engine. The configured
			// upstream always uses the existing socketless reply fixture.
			generation := engine.Generation{}
			d := &Daemon{}
			state := &fakeIPState{generation: generation}
			dial := probeResolutionReply(t, name, ip, 60)
			dialCalls := 0
			cfg := dnsfront.Config{
				Upstreams: []model.Upstream{upstream},
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					dialCalls++
					if got := ctx.Value(fakeIPGenerationKey{}); got != generation {
						t.Errorf("fake dial generation = %v, want the request generation", got)
					}
					return dial(ctx, network, address)
				},
				OnRoute: func(string) {
					if tt.replace {
						replacement := *state
						d.fakeIP.Store(&replacement)
					}
				},
			}
			ctx := t.Context()
			var blockedPeer string
			if tt.peer {
				ctx = adapter.WithContext(ctx, &adapter.InboundContext{Source: M.Socksaddr{Addr: peer.Addr(), Port: peer.Port()}})
				cfg.ClientIPUpstream = &upstream
				cfg.Blocked = func(string) bool { return true }
				cfg.OnBlock = func(_, client, _ string) { blockedPeer = client }
			}
			state.resolver = dnsfront.New(cfg)
			t.Cleanup(func() { _ = state.resolver.Close() })
			if tt.protected {
				state.plan.ProtectedPrefixes = []netip.Prefix{netip.PrefixFrom(ip, 32)}
			}
			if !tt.inactive {
				d.fakeIP.Store(state)
			}

			q := new(dns.Msg).SetQuestion(name, dns.TypeA)
			resp, err := d.resolveFakeIP(ctx, generation, q)
			if dialCalls != tt.wantDial {
				t.Errorf("fake dials = %d, want %d", dialCalls, tt.wantDial)
			}
			if tt.peer && blockedPeer != peer.String() {
				t.Errorf("blocked peer = %q, want %q", blockedPeer, peer)
			}
			if tt.wantErr != "" {
				if resp != nil || err == nil || err.Error() != tt.wantErr {
					t.Errorf("resolution = reply present %t, error %v; want no reply and %q", resp != nil, err, tt.wantErr)
				}
				return
			}
			if err != nil || resp == nil || resp.Id != q.Id || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
				t.Fatalf("stable policy returned %v, %v; want one successful answer", resp, err)
			}
			if a, ok := resp.Answer[0].(*dns.A); !ok || a.Hdr.Name != name || a.A.String() != ip.String() {
				t.Errorf("stable policy answer = %v, want %s A %s", resp.Answer[0], name, ip)
			}
		})
	}
}
