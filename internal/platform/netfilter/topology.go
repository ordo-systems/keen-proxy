package netfilter

import (
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

// Compatibility aliases for callers not yet migrated to internal/platform/topology.
type (
	Topology         = topology.Topology
	IngressSelection = topology.IngressSelection
	IngressSkip      = topology.IngressSkip
)

// ReadConfigTopology delegates to topology.ReadConfigTopology.
func ReadConfigTopology(cfg *model.Config) (Topology, error) {
	return topology.ReadConfigTopology(cfg)
}

// ReadTopology delegates to topology.ReadTopology.
func ReadTopology(lan model.LAN) (Topology, error) {
	return topology.ReadTopology(lan)
}

// ReadScopedTopology delegates to topology.ReadScopedTopology.
func ReadScopedTopology(lan model.LAN, scope *model.OpenWrtScope) (Topology, error) {
	return topology.ReadScopedTopology(lan, scope)
}
