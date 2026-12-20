package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/stretchr/testify/assert"
)

func TestAppliedIngressWithPendingDependencies(t *testing.T) {
	const lanName = "br-lan"
	d := &Daemon{
		cfg: &model.Config{LAN: model.LAN{Interface: lanName}},
		interceptionRuntime: interceptionRuntime{
			plan:                netfilter.Plan{Interfaces: []string{lanName}},
			topology:            topology.Topology{Ingress: topology.IngressSelection{LegacyInterface: lanName}},
			ingressInstalled:    true,
			planOn:              true,
			dependenciesPending: true,
		},
	}

	lan, ingress, known, _ := d.AppliedIngress()
	assert.Equal(t, lanName, lan.Interface, "pending dependencies: want configured LAN")
	assert.False(t, known, "pending dependencies: want unknown ingress")
	assert.Equal(t, topology.IngressSelection{}, ingress, "pending dependencies: want unknown ingress")

	d.mu.Lock()
	d.dependenciesPending = false
	d.mu.Unlock()
	lan, ingress, known, _ = d.AppliedIngress()
	want := topology.IngressSelection{Interfaces: []string{lanName}, LegacyInterface: lanName}
	assert.Equal(t, lanName, lan.Interface, "ready dependencies: want configured LAN")
	assert.True(t, known, "ready dependencies: want known ingress")
	assert.Equal(t, want, ingress, "ready dependencies")
}
