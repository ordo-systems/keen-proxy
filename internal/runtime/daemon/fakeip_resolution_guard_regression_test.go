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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
					assert.Equal(t, generation, ctx.Value(fakeIPGenerationKey{}), "fake dial generation")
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
			assert.Equal(t, tt.wantDial, dialCalls, "fake dials")
			if tt.peer {
				assert.Equal(t, peer.String(), blockedPeer, "blocked peer")
			}
			if tt.wantErr != "" {
				assert.Nil(t, resp, "want no reply")
				assert.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err, "stable policy returned %v", resp)
			require.NotNil(t, resp, "stable policy returned nil reply")
			require.Equal(t, q.Id, resp.Id, "stable policy reply ID")
			require.Equal(t, dns.RcodeSuccess, resp.Rcode, "stable policy rcode")
			require.Len(t, resp.Answer, 1, "stable policy answer count")
			a, ok := resp.Answer[0].(*dns.A)
			if assert.True(t, ok, "stable policy answer = %v, want %s A %s", resp.Answer[0], name, ip) {
				assert.Equal(t, name, a.Hdr.Name)
				assert.Equal(t, ip.String(), a.A.String())
			}
		})
	}
}
