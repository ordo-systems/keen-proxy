package daemon

import (
	"context"
	"slices"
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
// A nonempty policy with an empty map is a valid, empty host snapshot.
type ndmsRouting struct {
	policy  string
	members map[string]bool // known MAC -> belongs to policy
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

func (s *ndmsState) readReason(policy string) string {
	if s.reason != "" {
		return s.reason
	}
	if s.latest.policies == nil {
		return ndmsPlatform
	}
	if policy != "" && !slices.ContainsFunc(s.latest.policies, func(p NDMSPolicy) bool { return p.ID == policy }) {
		return ndmsMissing
	}
	return ""
}

func (s *ndmsState) acceptedFor(policy string) ndmsRouting {
	if policy != "" && s.accepted.policy == policy {
		return s.accepted
	}
	return ndmsRouting{}
}

// candidate reuses an immutable accepted map until a complete snapshot for the
// requested policy changes it. Read errors never turn known members into Off.
func (s *ndmsState) candidate(policy string) (ndmsRouting, bool) {
	accepted := s.acceptedFor(policy)
	if policy == "" || s.readReason(policy) != "" || s.matches(accepted, policy) {
		return accepted, false
	}
	members := make(map[string]bool, len(s.latest.hosts))
	for mac, id := range s.latest.hosts {
		members[mac] = id == policy
	}
	return ndmsRouting{policy: policy, members: members}, true
}

func (s *ndmsState) matches(routing ndmsRouting, policy string) bool {
	if routing.policy != policy || len(routing.members) != len(s.latest.hosts) {
		return false
	}
	for mac, id := range s.latest.hosts {
		if member, known := routing.members[mac]; !known || member != (id == policy) {
			return false
		}
	}
	return true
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
	var policy string
	if d.cfg != nil {
		policy = d.cfg.NDMSPolicy
	}
	status := NDMSPolicyStatus{State: "ready", Policies: slices.Clone(d.ndms.latest.policies), Reason: d.ndms.readReason(policy)}
	if status.Policies == nil {
		status.Policies = []NDMSPolicy{}
	}
	accepted := d.ndms.acceptedFor(policy)
	if status.Reason == "" && policy != "" && d.startupBlocked == nil && !d.ndms.matches(accepted, policy) {
		status.Reason = ndmsRead // the latest router state is not in the accepted plan yet
	}
	switch {
	case status.Reason == "":
	case status.Reason == ndmsPlatform && accepted.policy == "":
		// Only a real platform without an accepted overlay is unsupported. A
		// retained overlay keeps its catalog selectable while it still applies.
		status.State = "unsupported"
	case d.ndms.latest.policies != nil || accepted.policy != "":
		// A catalog read at least once (even an empty one) or a retained
		// overlay keeps the selection usable while the reason is reported.
		status.State = "stale"
	default:
		status.State = "unavailable"
	}
	return status
}
