package daemon

import (
	"context"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// NDMSPolicy identifies one router-owned policy by its opaque ID.
type NDMSPolicy struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// NDMSPolicyStatus exposes discovery and reconciliation without host records or raw RCI errors.
type NDMSPolicyStatus struct {
	State    string       `json:"state"`
	Policies []NDMSPolicy `json:"policies"`
	Reason   string       `json:"reason,omitempty"`
}

// ndmsRouting represents a complete overlay accepted by the routing plan.
// The raw host IDs let Apply reproject the same selection when group assignments
// change during a failed poll. A nonempty selection can have an empty host table.
type ndmsRouting struct {
	profiles          map[string]bool   // configured ID -> participates in routing
	hosts             map[string]string // last accepted, unfiltered host table
	members           map[string]string // MACs controlled by NDMS -> participating ID, or empty for Off
	inheritUnassigned bool
}

type ndmsState struct {
	latest   ndmsSnapshot
	reason   string
	accepted ndmsRouting
}

func (s *ndmsState) observe(snapshot ndmsSnapshot, reason string) {
	s.reason = reason
	if reason == "" {
		s.latest = snapshot
	}
}

func ndmsConfigured(cfg *model.Config) bool {
	return cfg != nil && (cfg.NDMSPolicy != "" || len(cfg.NDMSProfiles) != 0)
}

func (s *ndmsState) readReason(cfg *model.Config) string {
	if s.reason != "" {
		return s.reason
	}
	if s.latest.policies == nil {
		return ndmsPlatform
	}
	if cfg != nil {
		for p := range cfg.NDMSRoutingProfiles() {
			if !slices.ContainsFunc(s.latest.policies, func(discovered NDMSPolicy) bool { return discovered.ID == p.ID }) {
				return ndmsMissing
			}
		}
	}
	return ""
}

func (s *ndmsState) acceptedFor(cfg *model.Config) ndmsRouting {
	if cfg == nil || len(s.accepted.profiles) == 0 {
		return ndmsRouting{}
	}
	n := 0
	for p := range cfg.NDMSRoutingProfiles() {
		if _, ok := s.accepted.profiles[p.ID]; !ok {
			return ndmsRouting{}
		}
		n++
	}
	if n != len(s.accepted.profiles) {
		return ndmsRouting{}
	}
	return s.accepted
}

// candidate uses a complete poll or the last accepted host table for the exact
// same mapped IDs. The boolean reports a changed projection that must be applied
// before the candidate can be accepted.
func (s *ndmsState) candidate(cfg *model.Config) (ndmsRouting, bool) {
	if !ndmsConfigured(cfg) {
		return ndmsRouting{}, false
	}
	accepted := s.acceptedFor(cfg)
	projectionChanged := accepted.profiles == nil || accepted.inheritUnassigned != cfg.NDMSInheritUnassigned
	if !projectionChanged {
		for p := range cfg.NDMSRoutingProfiles() {
			if accepted.profiles[p.ID] != cfg.NDMSProfileParticipates(p) {
				projectionChanged = true
				break
			}
		}
	}
	hosts := s.latest.hosts
	if s.readReason(cfg) != "" {
		if accepted.profiles == nil || !projectionChanged {
			return accepted, false
		}
		hosts = accepted.hosts
	}
	if !projectionChanged && s.matches(accepted) {
		// Even a move between two Off profiles matters if one is enabled later.
		accepted.hosts = hosts
		return accepted, false
	}
	routing := ndmsRouting{
		profiles: accepted.profiles, hosts: hosts, members: make(map[string]string, len(hosts)),
		inheritUnassigned: cfg.NDMSInheritUnassigned,
	}
	if projectionChanged {
		routing.profiles = make(map[string]bool)
		for p := range cfg.NDMSRoutingProfiles() {
			routing.profiles[p.ID] = cfg.NDMSProfileParticipates(p)
		}
	}
	for mac, id := range hosts {
		if !routing.controls(id) {
			continue
		}
		routing.members[mac] = routing.participatingID(id)
	}
	return routing, true
}

// controls distinguishes a missing explicit router policy from an unmapped one.
func (r ndmsRouting) controls(id string) bool {
	return id != "" || !r.inheritUnassigned
}

func (r ndmsRouting) participatingID(id string) string {
	if r.profiles[id] {
		return id
	}
	return ""
}

func (s *ndmsState) matches(routing ndmsRouting) bool {
	if len(routing.profiles) == 0 || len(routing.members) > len(s.latest.hosts) {
		return false
	}
	remaining := len(routing.members)
	for mac, id := range s.latest.hosts {
		if !routing.controls(id) {
			continue
		}
		if member, known := routing.members[mac]; !known || member != routing.participatingID(id) {
			return false
		}
		remaining--
	}
	return remaining == 0
}

func (d *Daemon) pollNDMS(ctx context.Context) (ndmsSnapshot, string) {
	if d.readNDMS == nil {
		return ndmsSnapshot{}, ndmsPlatform
	}
	return d.readNDMS(ctx)
}

// NDMSPolicy reads the watchdog's cached discovery and the last accepted overlay.
func (d *Daemon) NDMSPolicy() NDMSPolicyStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	status := NDMSPolicyStatus{State: "ready", Policies: slices.Clone(d.ndms.latest.policies), Reason: d.ndms.readReason(d.cfg)}
	if status.Policies == nil {
		status.Policies = []NDMSPolicy{}
	}
	accepted := d.ndms.acceptedFor(d.cfg)
	if status.Reason == "" && ndmsConfigured(d.cfg) && d.startupBlocked == nil && !d.ndms.matches(accepted) {
		status.Reason = ndmsRead // the latest router state is not in the accepted plan yet
	}
	switch {
	case status.Reason == "":
	case status.Reason == ndmsPlatform && len(accepted.profiles) == 0:
		// Only a real platform without an accepted overlay is unsupported. A
		// retained overlay keeps its catalog selectable while it still applies.
		status.State = "unsupported"
	case d.ndms.latest.policies != nil || len(accepted.profiles) != 0:
		// A catalog read at least once (even an empty one) or a retained
		// overlay keeps the selection usable while the reason is reported.
		status.State = "stale"
	default:
		status.State = "unavailable"
	}
	return status
}
