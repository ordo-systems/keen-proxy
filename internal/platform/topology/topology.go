package topology

import (
	"net/netip"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// Topology is the runtime snapshot shared by protected destinations and
// eligible ingress interfaces. Callers must use one snapshot per decision so
// firewall rules cannot mix route and interface views from different moments.
type Topology struct {
	ProtectedPrefixes   []netip.Prefix
	ProtectedInterfaces map[string]string // Linux names excluded by WAN or default-route evidence, with reasons
	// LANConfirmationCandidates binds each configured ingress eligible for
	// expert confirmation to this snapshot. Discovery is not authorization.
	LANConfirmationCandidates map[string]string
	Ingress                   IngressSelection
	PrimaryIfIndex            int    // primary device for ordinary FakeIP DNS; zero if ineligible
	ScopeIfIndex              int    // scoped socket device when both ingress and DNS address are eligible
	ScopeUnavailable          string // scoped DNS address or direct carrier is unavailable
	ScopeCarrierConflict      bool   // scoped direct carrier resolves to an explicitly configured WAN
}

// ReadConfigTopology uses the same snapshot policy for activation and dry-run.
// On Linux, every backend checks live WAN protection even on a single LAN.
func ReadConfigTopology(cfg *model.Config) (Topology, error) {
	if cfg.OpenWrtScope != nil {
		return readScopedConfigTopology(cfg)
	}
	if len(cfg.FakeIPNames()) != 0 {
		return readFakeIPTopology(cfg.LAN)
	}
	if cfg.Firewall.EffectiveBackend() == model.FirewallBackendNFTables {
		return readNativeTopology(cfg.LAN)
	}
	return readLegacyTopology(cfg.LAN, cfg.Intercept.Mode == model.InterceptTProxy)
}

// scopedDirectCarrier selects the bound device of the scope's own direct
// connection, not other group targets or the current default-route device.
func scopedDirectCarrier(cfg *model.Config) string {
	group := cfg.OpenWrtGroup()
	if group == nil {
		return ""
	}
	for i := range cfg.Connections {
		if connection := &cfg.Connections[i]; connection.ID == group.Target {
			return connection.RouterCarrierInterface()
		}
	}
	return ""
}

// IngressSelection reports which configured client-facing interfaces can
// receive interface-scoped interception rules. Configured interfaces that are
// missing, unnumbered, or known provider links stay in the configuration but
// are omitted from Interfaces until they become eligible.
type IngressSelection struct {
	Interfaces      []string
	Skipped         []IngressSkip
	LegacyInterface string // selected solely by legacy secondary-default compatibility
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
