package daemon

import (
	"context"
	"net/netip"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

// quarantineStaleBoundSourcesLocked fences retired members before replacing the
// active core. A constructor failure can otherwise keep the old class routing.
func (d *Daemon) quarantineStaleBoundSourcesLocked(candidate map[string][]string) {
	active := d.apply.loadActiveRouteMetadata()
	if active == nil {
		return
	}
	var retired map[netip.Addr]struct{}
	for tag, members := range active.boundClientMembers {
		for _, prefix := range members {
			if _, remains := slices.BinarySearch(candidate[tag], prefix); !remains {
				if retired == nil {
					retired = make(map[netip.Addr]struct{})
				}
				retired[netip.MustParsePrefix(prefix).Addr()] = struct{}{}
			}
		}
	}
	if len(retired) != 0 {
		if !d.boundClientFencePending && d.ndms.readReason(d.cfg) == "" {
			d.boundClientNDMS = d.ndms.latest
		}
		d.boundClientFencePending = true
		if err := d.eng.QuarantineSources(retired); err != nil {
			d.log.Error("close quarantined client streams", "err", err)
		}
	}
}

// repairQuarantinedInterceptionLocked is only for membership-only failures.
// The accepted core, topology and non-FakeIP firewall remain compatible.
func (d *Daemon) repairQuarantinedInterceptionLocked(ctx context.Context, previous engine.Generation) {
	if d.boundClientFencePending && !d.plan.FakeIP && previous != (engine.Generation{}) &&
		d.eng.Generation() == previous && d.planOn {
		d.checkAcceptedFirewall(ctx, "watchdog")
	}
}

func (d *Daemon) clearBoundClientFenceLocked() {
	if d.boundClientFencePending {
		d.eng.ClearSourceQuarantine()
		d.boundClientFencePending = false
		d.boundClientNDMS = ndmsSnapshot{}
	}
}

// runtimeNDMSCandidateLocked retains the last complete observation during a
// fence. A failed poll must not reopen an obsolete accepted client's class.
func (d *Daemon) runtimeNDMSCandidateLocked(cfg *model.Config) (ndmsRouting, bool) {
	state := d.ndms
	if d.boundClientFencePending {
		if state.readReason(d.cfg) == "" {
			d.boundClientNDMS = state.latest
		}
		if state.readReason(cfg) != "" {
			state.latest = d.boundClientNDMS
			state.reason = ""
		}
	}
	return state.candidate(cfg)
}
