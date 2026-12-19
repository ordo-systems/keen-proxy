package daemon

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

// cloneLAN keeps the mutable network policy private to each snapshot.
func cloneLAN(lan model.LAN) model.LAN {
	lan.AdditionalInterfaces = slices.Clone(lan.AdditionalInterfaces)
	lan.AdditionalWANs = slices.Clone(lan.AdditionalWANs)
	lan.ConfirmedLANs = maps.Clone(lan.ConfirmedLANs)
	return lan
}

// normalizeStrictIngress prevents changes in ingress policy from granting the
// legacy exception. Draft fields never downgrade saved strictness.
func normalizeStrictIngress(next, previous *model.Config) {
	lan := &next.LAN
	lan.StrictIngress = lan.StrictIngress || len(lan.ConfirmedLANs) != 0
	if previous != nil {
		before := previous.LAN
		lan.StrictIngress = lan.StrictIngress || before.StrictIngress || len(before.ConfirmedLANs) != 0 ||
			lanIngressChanged(before, *lan) || !slices.Equal(before.AdditionalWANs, lan.AdditionalWANs) ||
			previous.Firewall.EffectiveBackend() != next.Firewall.EffectiveBackend() ||
			(previous.OpenWrtScope != nil && next.OpenWrtScope == nil)
	}
}

// newLANConfirmations identifies added and replaced evidence, not revocations.
func newLANConfirmations(previous, next map[string]string) []string {
	var names []string
	for name, digest := range next {
		if old, ok := previous[name]; !ok || old != digest {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// prepareLANConfirmationsLocked checks new authority before any cleanup. The
// caller reuses the same topology to compile; retained evidence can stay dormant.
func (d *Daemon) prepareLANConfirmationsLocked(ctx context.Context, cfg *model.Config) (*netfilter.Topology, error) {
	normalizeStrictIngress(cfg, d.cfg)
	var before map[string]string
	if d.cfg != nil {
		before = d.cfg.LAN.ConfirmedLANs
	}
	names := newLANConfirmations(before, cfg.LAN.ConfirmedLANs)
	if len(names) == 0 {
		return nil, nil
	}
	topology, err := d.readApplyTopology(ctx, cfg)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		digest, ok := topology.LANConfirmationCandidates[name]
		if !ok || digest != cfg.LAN.ConfirmedLANs[name] || !slices.Contains(topology.Ingress.Interfaces, name) {
			return nil, &configStageError{reason: fmt.Sprintf("lan.confirmed_lans: confirmation for %q is no longer current; reload interfaces and confirm again", name)}
		}
	}
	return &topology, nil
}
