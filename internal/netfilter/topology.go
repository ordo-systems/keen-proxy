package netfilter

import (
	"net/netip"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// Topology is the runtime snapshot shared by protected destinations and
// eligible ingress interfaces. Callers must use one snapshot per decision so
// firewall rules cannot mix route and interface views from different moments.
type Topology struct {
	ProtectedPrefixes []netip.Prefix
	Ingress           IngressSelection
	PrimaryIfIndex    int    // primary device for ordinary FakeIP DNS; zero if absent
	ScopeIfIndex      int    // scoped socket device when both ingress and DNS address are eligible
	ScopeUnavailable  string // scoped DNS address is unavailable on an otherwise eligible ingress
}

// ReadConfigTopology uses the same snapshot policy for activation and dry-run.
// A scope or the native backend needs the kernel view even on a single LAN.
func ReadConfigTopology(cfg *model.Config) (Topology, error) {
	if cfg.OpenWrtScope != nil {
		return ReadScopedTopology(cfg.LAN, cfg.OpenWrtScope)
	}
	if len(cfg.FakeIPNames()) != 0 {
		return readFakeIPTopology(cfg.LAN)
	}
	if cfg.Firewall.EffectiveBackend() == model.FirewallBackendNFTables {
		return readNativeTopology(cfg.LAN)
	}
	return ReadTopology(cfg.LAN)
}

// IngressSelection reports which configured client-facing interfaces can
// receive interface-scoped interception rules. Configured interfaces that are
// missing, unnumbered, or known provider links stay in the configuration but
// are omitted from Interfaces until they become eligible.
type IngressSelection struct {
	Interfaces []string
	Skipped    []IngressSkip
}

// IngressSkip explains why one configured interface is not intercepted.
type IngressSkip struct {
	Interface string
	Reason    string
}

// Reason returns the recorded reason for name, or an empty string.
func (i IngressSelection) Reason(name string) string {
	for _, skipped := range i.Skipped {
		if skipped.Interface == name {
			return skipped.Reason
		}
	}
	return ""
}
