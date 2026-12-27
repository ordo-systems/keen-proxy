//go:build !linux

package topology

import (
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// ReadTopology has no kernel snapshot on non-Linux development builds.
// Dry-run and tests use the configured ingress minus explicit WAN exclusions.
func ReadTopology(lan model.LAN) (Topology, error) {
	protected := make(map[string]string)
	for _, name := range lan.WANInterfaces() {
		protected[name] = "configured WAN interface"
	}
	names := lan.IngressInterfaces()
	ingress := IngressSelection{Interfaces: names[:0]}
	for _, name := range names {
		if reason := protected[name]; reason != "" {
			ingress.Skipped = append(ingress.Skipped, IngressSkip{Interface: name, Reason: reason})
		} else {
			ingress.Interfaces = append(ingress.Interfaces, name)
		}
	}
	return Topology{Ingress: ingress, ProtectedInterfaces: protected}, nil
}

// ReadScopedTopology is a compile-only stand-in on non-Linux platforms.
func ReadScopedTopology(lan model.LAN, _ *model.OpenWrtScope) (Topology, error) {
	return ReadTopology(lan)
}

func readScopedConfigTopology(cfg *model.Config) (Topology, error) {
	return ReadScopedTopology(cfg.LAN, cfg.OpenWrtScope)
}

func readFakeIPTopology(lan model.LAN) (Topology, error) {
	return ReadTopology(lan)
}

func readLegacyTopology(lan model.LAN, _ bool) (Topology, error) {
	return ReadTopology(lan)
}

func readNativeTopology(lan model.LAN) (Topology, error) {
	return ReadTopology(lan)
}
