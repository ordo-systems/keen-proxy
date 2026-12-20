package dnsfront

import (
	"context"
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestWrappedUDPResolverUsesDatagramFraming(t *testing.T) {
	s := New(Config{
		Upstreams: []model.Upstream{fakeUpstream(t, "192.0.2.34")},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return struct{ net.Conn }{c}, nil
		},
	})
	defer s.CloseIdle()
	r, _ := s.ResolveRaw(t.Context(), new(dns.Msg).SetQuestion("work.example.", dns.TypeA))
	require.Equal(t, "192.0.2.34", firstA(r), "wrapped UDP query returned %v", r)
}
