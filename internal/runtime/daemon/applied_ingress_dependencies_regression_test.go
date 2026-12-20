package daemon

import (
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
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
	if lan.Interface != lanName || known || !reflect.DeepEqual(ingress, topology.IngressSelection{}) {
		t.Errorf("pending dependencies: LAN = %q, ingress = %+v, known = %t; want configured LAN and unknown ingress",
			lan.Interface, ingress, known)
	}

	d.mu.Lock()
	d.dependenciesPending = false
	d.mu.Unlock()
	lan, ingress, known, _ = d.AppliedIngress()
	want := topology.IngressSelection{Interfaces: []string{lanName}, LegacyInterface: lanName}
	if lan.Interface != lanName || !known || !reflect.DeepEqual(ingress, want) {
		t.Errorf("ready dependencies: LAN = %q, ingress = %+v, known = %t; want configured LAN and %+v",
			lan.Interface, ingress, known, want)
	}
}
