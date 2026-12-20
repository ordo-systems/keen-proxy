package daemon

import (
	"bytes"
	"log/slog"
	"net/netip"
	"reflect"
	"testing"
)

func TestBoundMembershipRetirementFence(t *testing.T) {
	const retained = "192.0.2.1/32"
	const moved = "192.0.2.2/32"
	const removed = "192.0.2.3/32"
	const added = "192.0.2.4/32"

	run := func(t *testing.T, d *Daemon, candidate map[string][]string) {
		t.Helper()
		var logs bytes.Buffer
		d.log = slog.New(slog.NewTextHandler(&logs, nil))
		d.mu.Lock()
		d.quarantineStaleBoundSourcesLocked(candidate)
		d.mu.Unlock()
		if logs.Len() != 0 {
			t.Errorf("fencing with no active streams emitted a diagnostic: %s", &logs)
		}
	}
	check := func(t *testing.T, d *Daemon, pending bool, snapshot ndmsSnapshot, quarantined ...string) {
		t.Helper()
		if d.boundClientFencePending != pending || !reflect.DeepEqual(d.boundClientNDMS, snapshot) {
			t.Errorf("pending=%t NDMS=%+v; want pending=%t NDMS=%+v", d.boundClientFencePending, d.boundClientNDMS, pending, snapshot)
		}
		want := map[string]bool{}
		for _, prefix := range quarantined {
			want[prefix] = true
		}
		for _, prefix := range []string{retained, moved, removed, added} {
			addr := netip.MustParsePrefix(prefix).Addr()
			if got := d.eng.SourceQuarantined(addr); got != want[prefix] {
				t.Errorf("source %v quarantined = %t, want %t", addr, got, want[prefix])
			}
		}
	}
	latest := ndmsSnapshot{policies: []NDMSPolicy{{ID: "fresh"}}, hosts: map[string]string{"02:00:00:00:00:01": "fresh"}}
	previous := ndmsSnapshot{policies: []NDMSPolicy{{ID: "accepted"}}, hosts: map[string]string{"02:00:00:00:00:02": "accepted"}}
	active := &routeMetadata{boundClientMembers: map[string][]string{"old": {retained, moved}, "gone": {removed}}}

	t.Run("no_retirement", func(t *testing.T) {
		d := &Daemon{deviceRuntime: deviceRuntime{ndms: ndmsState{latest: latest}}}
		run(t, d, map[string][]string{"old": {retained}})
		check(t, d, false, ndmsSnapshot{})

		d.apply.activeRouteMetadata.Store(active)
		run(t, d, map[string][]string{"old": {retained, moved, added}, "gone": {removed}})
		check(t, d, false, ndmsSnapshot{})
	})

	t.Run("moved_and_removed", func(t *testing.T) {
		d := &Daemon{deviceRuntime: deviceRuntime{ndms: ndmsState{latest: latest}}}
		d.apply.activeRouteMetadata.Store(active)
		run(t, d, map[string][]string{"old": {retained}, "new": {moved, added}})
		check(t, d, true, latest, moved, removed)

		// A later fence adds to the old one until a replacement succeeds.
		d.ndms.latest = previous
		run(t, d, map[string][]string{"new": {moved}, "gone": {removed}})
		check(t, d, true, latest, retained, moved, removed)
	})

	t.Run("failed_observation", func(t *testing.T) {
		d := &Daemon{
			deviceRuntime: deviceRuntime{
				ndms:            ndmsState{latest: latest, reason: ndmsRead},
				boundClientNDMS: previous,
			},
		}
		d.apply.activeRouteMetadata.Store(&routeMetadata{boundClientMembers: map[string][]string{"only": {removed}}})
		run(t, d, nil)
		check(t, d, true, previous, removed)
	})
}
