package failover

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDNSRecoveryTimer(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	var nilRec *DNSRecovery
	require.False(t, nilRec.Ready(t0, 0), "nil DNSRecovery must not be ready")

	var r DNSRecovery
	require.False(t, r.Ready(t0, 0), "zero DNSRecovery must not be ready")

	r.ObserveFailure("vpnA", t0)
	require.Equal(t, "vpnA", r.Active, "after first failure: %+v", r)
	require.Equal(t, t0, r.Since, "after first failure: %+v", r)
	// Repeated failure on the same active VPN preserves original Since.
	r.ObserveFailure("vpnA", t0.Add(10*time.Second))
	require.Equal(t, t0, r.Since, "repeated observation reset Since: %+v", r)
	require.False(t, r.Ready(t0.Add(29*time.Second), 30*time.Second), "ready before downAfter")
	require.True(t, r.Ready(t0.Add(30*time.Second), 30*time.Second), "not ready at downAfter")

	// Switching active restarts the timer.
	t1 := t0.Add(40 * time.Second)
	r.ObserveFailure("vpnB", t1)
	require.Equal(t, "vpnB", r.Active, "active switch did not reset timer: %+v", r)
	require.Equal(t, t1, r.Since, "active switch did not reset timer: %+v", r)
	require.False(t, r.Ready(t1.Add(time.Second), 30*time.Second), "active switch did not reset timer: %+v", r)

	r.Reset()
	require.Equal(t, DNSRecovery{}, r, "Reset did not clear timer")
	require.False(t, r.Ready(t1.Add(time.Hour), 0), "Reset did not clear timer")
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
		assert.Equal(t, want, DNSRecoveryVPN(cfg, id), "DNSRecoveryVPN(%q)", id)
	}
}

func TestRegularAndManualDNSRecoveryChains(t *testing.T) {
	allVPN := func(id string) bool { return id != model.TargetDirect && id != "disabled" }

	t.Run("regular chain slices from active", func(t *testing.T) {
		chain := []string{"a", "b", "c", model.TargetDirect}
		require.Equal(t, chain, RegularDNSRecoveryChain(chain, "", allVPN), "empty active")
		require.Equal(t, []string{"b", "c", model.TargetDirect}, RegularDNSRecoveryChain(chain, "b", allVPN), "middle active")
		require.Nil(t, RegularDNSRecoveryChain(chain, model.TargetDirect, allVPN), "ineligible active")
		require.Nil(t, RegularDNSRecoveryChain([]string{"a"}, "a", allVPN), "single-element chain")
	})

	t.Run("manual order rotates active without mutating input", func(t *testing.T) {
		orig := []string{"a", "b", "c"}
		got := ManualDNSRecoveryOrder(orig, "c", allVPN)
		require.Equal(t, []string{"c", "a", "b"}, got, "rotated order")
		require.Equal(t, []string{"a", "b", "c"}, orig, "ManualDNSRecoveryOrder mutated caller slice")
		require.Equal(t, orig, ManualDNSRecoveryOrder(orig, "a", allVPN), "head active")
		require.Nil(t, ManualDNSRecoveryOrder(orig, "missing", allVPN), "missing active")
	})
}

func TestRecoveryProbeMembersAndTargetSelection(t *testing.T) {
	eligible := func(id string) bool { return id != model.TargetDirect && id != "disabled" }

	members := RecoveryProbeMembers(
		[]string{"active", "disabled", "backup1", model.TargetDirect, "backup2"},
		[]string{"active", "backup1", "disabled", "unrelated"},
		eligible,
	)
	require.Equal(t, []string{"active", "backup1"}, members)
	require.Nil(t, RecoveryProbeMembers([]string{"active", "backup1"}, []string{"backup1"}, eligible), "active not probed must return nil")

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
	require.True(t, ok)
	require.Equal(t, "active", cur)
	require.Equal(t, "backup2", next)

	// Active did not fail -> no switch.
	ev["active"] = RecoveryNone
	_, _, ok = PickDNSRecoveryTarget(
		[]string{"active", "backup2"},
		func(id string) RecoveryEvidence { return ev[id] },
		eligible,
	)
	require.False(t, ok, "PickDNSRecoveryTarget switched when active did not fail")

	// No reachable backup -> no switch.
	ev["active"] = RecoveryFailed
	ev["backup2"] = RecoveryFailed
	_, _, ok = PickDNSRecoveryTarget(
		[]string{"active", "backup2"},
		func(id string) RecoveryEvidence { return ev[id] },
		eligible,
	)
	require.False(t, ok, "PickDNSRecoveryTarget switched when no backup reached")
}
