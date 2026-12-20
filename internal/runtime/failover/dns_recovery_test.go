package failover

import (
	"slices"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDNSRecoveryTimer(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	var nilRec *DNSRecovery
	if nilRec.Ready(t0, 0) {
		t.Fatal("nil DNSRecovery must not be ready")
	}

	var r DNSRecovery
	if r.Ready(t0, 0) {
		t.Fatal("zero DNSRecovery must not be ready")
	}

	r.ObserveFailure("vpnA", t0)
	if r.Active != "vpnA" || r.Since != t0 {
		t.Fatalf("after first failure: %+v", r)
	}
	// Repeated failure on the same active VPN preserves original Since.
	r.ObserveFailure("vpnA", t0.Add(10*time.Second))
	if r.Since != t0 {
		t.Fatalf("repeated observation reset Since: %+v", r)
	}
	if r.Ready(t0.Add(29*time.Second), 30*time.Second) {
		t.Fatal("ready before downAfter")
	}
	if !r.Ready(t0.Add(30*time.Second), 30*time.Second) {
		t.Fatal("not ready at downAfter")
	}

	// Switching active restarts the timer.
	t1 := t0.Add(40 * time.Second)
	r.ObserveFailure("vpnB", t1)
	if r.Active != "vpnB" || r.Since != t1 || r.Ready(t1.Add(time.Second), 30*time.Second) {
		t.Fatalf("active switch did not reset timer: %+v", r)
	}

	r.Reset()
	if r != (DNSRecovery{}) || r.Ready(t1.Add(time.Hour), 0) {
		t.Fatalf("Reset did not clear timer: %+v", r)
	}
}

func TestDNSRecoveryVPN(t *testing.T) {
	cfg := &model.Config{
		Connections: []model.Connection{
			{ID: "vpn"},
			{ID: "disabled", Disabled: true},
			{ID: "paused", Subscription: "off"},
		},
		Subscriptions: []model.Subscription{{ID: "off", Disabled: true}},
	}
	for id, want := range map[string]bool{
		"vpn":              true,
		"disabled":         false,
		"paused":           false,
		model.TargetDirect: false,
		model.TargetBlock:  false,
		"missing":          false,
	} {
		if got := DNSRecoveryVPN(cfg, id); got != want {
			t.Errorf("DNSRecoveryVPN(%q) = %t, want %t", id, got, want)
		}
	}
}

func TestRegularAndManualDNSRecoveryChains(t *testing.T) {
	allVPN := func(id string) bool { return id != model.TargetDirect && id != "disabled" }

	t.Run("regular chain slices from active", func(t *testing.T) {
		chain := []string{"a", "b", "c", model.TargetDirect}
		if got := RegularDNSRecoveryChain(chain, "", allVPN); !slices.Equal(got, chain) {
			t.Fatalf("empty active = %v, want %v", got, chain)
		}
		if got := RegularDNSRecoveryChain(chain, "b", allVPN); !slices.Equal(got, []string{"b", "c", model.TargetDirect}) {
			t.Fatalf("middle active = %v, want [b c direct]", got)
		}
		if got := RegularDNSRecoveryChain(chain, model.TargetDirect, allVPN); got != nil {
			t.Fatalf("ineligible active = %v, want nil", got)
		}
		if got := RegularDNSRecoveryChain([]string{"a"}, "a", allVPN); got != nil {
			t.Fatalf("single-element chain = %v, want nil", got)
		}
	})

	t.Run("manual order rotates active without mutating input", func(t *testing.T) {
		orig := []string{"a", "b", "c"}
		got := ManualDNSRecoveryOrder(orig, "c", allVPN)
		if !slices.Equal(got, []string{"c", "a", "b"}) {
			t.Fatalf("rotated order = %v, want [c a b]", got)
		}
		if !slices.Equal(orig, []string{"a", "b", "c"}) {
			t.Fatalf("ManualDNSRecoveryOrder mutated caller slice: %v", orig)
		}
		if got := ManualDNSRecoveryOrder(orig, "a", allVPN); !slices.Equal(got, orig) {
			t.Fatalf("head active = %v, want %v", got, orig)
		}
		if got := ManualDNSRecoveryOrder(orig, "missing", allVPN); got != nil {
			t.Fatalf("missing active = %v, want nil", got)
		}
	})
}

func TestRecoveryProbeMembersAndTargetSelection(t *testing.T) {
	eligible := func(id string) bool { return id != model.TargetDirect && id != "disabled" }

	members := RecoveryProbeMembers(
		[]string{"active", "disabled", "backup1", model.TargetDirect, "backup2"},
		[]string{"active", "backup1", "disabled", "unrelated"},
		eligible,
	)
	if !slices.Equal(members, []string{"active", "backup1"}) {
		t.Fatalf("RecoveryProbeMembers = %v, want [active backup1]", members)
	}
	if got := RecoveryProbeMembers([]string{"active", "backup1"}, []string{"backup1"}, eligible); got != nil {
		t.Fatalf("active not probed must return nil, got %v", got)
	}

	ev := map[string]RecoveryEvidence{
		"active":   RecoveryFailed,
		"disabled": RecoveryReached,
		"backup1":  RecoveryFailed,
		"backup2":  RecoveryReached,
		"backup3":  RecoveryReached,
	}
	cur, next, ok := PickDNSRecoveryTarget(
		[]string{"active", "disabled", "backup1", "backup2", "backup3"},
		func(id string) RecoveryEvidence { return ev[id] },
		eligible,
	)
	if !ok || cur != "active" || next != "backup2" {
		t.Fatalf("PickDNSRecoveryTarget = (%q, %q, %t), want (active, backup2, true)", cur, next, ok)
	}

	// Active did not fail -> no switch.
	ev["active"] = RecoveryNone
	if _, _, ok := PickDNSRecoveryTarget(
		[]string{"active", "backup2"},
		func(id string) RecoveryEvidence { return ev[id] },
		eligible,
	); ok {
		t.Fatal("PickDNSRecoveryTarget switched when active did not fail")
	}

	// No reachable backup -> no switch.
	ev["active"] = RecoveryFailed
	ev["backup2"] = RecoveryFailed
	if _, _, ok := PickDNSRecoveryTarget(
		[]string{"active", "backup2"},
		func(id string) RecoveryEvidence { return ev[id] },
		eligible,
	); ok {
		t.Fatal("PickDNSRecoveryTarget switched when no backup reached")
	}
}
