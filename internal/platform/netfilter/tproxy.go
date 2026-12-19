package netfilter

import (
	"context"

	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
)

// TProxyReadiness reports preliminary IPv4 TPROXY readiness, not traffic health.
type TProxyReadiness = kmods.TProxyReadiness

const (
	TProxyReady       = kmods.TProxyReady
	TProxyUnavailable = kmods.TProxyUnavailable
	TProxyUnknown     = kmods.TProxyUnknown
	TProxyProbeFailed = kmods.TProxyProbeFailed
)

// TProxyReadiness checks the configured firewall tools without installing rules.
// A legacy kernel inventory does not describe the nftables backend.
func (f *Firewall) TProxyReadiness(ctx context.Context) TProxyReadiness {
	return kmods.ProbeTProxyReadiness(ctx, f.iptablesPath())
}
