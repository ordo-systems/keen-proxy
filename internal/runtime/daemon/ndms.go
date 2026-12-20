package daemon

import (
	"context"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/ndms"
)

// NDMSPolicy identifies one router-owned policy by its opaque ID.
type NDMSPolicy = ndms.Policy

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
	projectionChanged := !accepted.matchesProfileProjection(cfg)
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
	return accepted.reproject(cfg, hosts, projectionChanged), true
}

// matchesProfileProjection compares participation and inheritance on the
// overlay selected by acceptedFor, which rejects different mapped IDs.
func (r ndmsRouting) matchesProfileProjection(cfg *model.Config) bool {
	if r.profiles == nil || r.inheritUnassigned != cfg.NDMSInheritUnassigned {
		return false
	}
	for p := range cfg.NDMSRoutingProfiles() {
		if r.profiles[p.ID] != cfg.NDMSProfileParticipates(p) {
			return false
		}
	}
	return true
}

// reproject builds fresh member assignments and shares the selected raw host
// table. It retains the accepted profile map only when the projection is unchanged.
func (accepted ndmsRouting) reproject(cfg *model.Config, hosts map[string]string, projectionChanged bool) ndmsRouting {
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
	return routing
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
	catalog := d.ndms.latest.policies
	policies := append([]NDMSPolicy{}, catalog...) // an owned list, including when empty
	reason := d.ndms.readReason(d.cfg)
	accepted := d.ndms.acceptedFor(d.cfg)
	if reason == "" && ndmsConfigured(d.cfg) && !d.apply.isStartupBlockedLocked() && !d.ndms.matches(accepted) {
		reason = ndmsRead // the latest router state is not in the accepted plan yet
	}
	return NDMSPolicyStatus{
		State:    ndmsPolicyState(reason, catalog != nil, len(accepted.profiles) != 0),
		Policies: policies,
		Reason:   reason,
	}
}

// ndmsPolicyState treats a discovered catalog (even if empty) or a matching
// retained overlay as selectable unless the platform is unsupported.
func ndmsPolicyState(reason string, hasCatalog, hasAccepted bool) string {
	switch {
	case reason == "":
		return "ready"
	case reason == ndmsPlatform && !hasAccepted:
		return "unsupported"
	case hasCatalog || hasAccepted:
		return "stale"
	default:
		return "unavailable"
	}
}
