package failover

import (
	"slices"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestHealthTransitionsAndHysteresis(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	var nilHealth *Health
	if nilHealth.Healthy() || nilHealth.Down(t0, 0) || nilHealth.HasSample() {
		t.Fatal("nil Health must not report healthy, down, or sampled")
	}

	h := &Health{}
	if h.Healthy() || h.Down(t0, 0) || h.HasSample() {
		t.Fatal("zero Health must not report healthy, down, or sampled")
	}

	// First confirmed success establishes Since and clears unknown state.
	h.Record(true, 15*time.Millisecond, "", t0)
	if !h.Healthy() || h.Down(t0, 0) || !h.HasSample() || h.Since != t0 || h.Checked != t0 {
		t.Fatalf("after first success: %+v", h)
	}

	// Consecutive success preserves Since and updates Checked/Latency.
	t1 := t0.Add(20 * time.Second)
	h.Record(true, 25*time.Millisecond, "", t1)
	if !h.Healthy() || h.Since != t0 || h.Checked != t1 || h.Latency != 25*time.Millisecond {
		t.Fatalf("consecutive success mutated Since unexpectedly: %+v", h)
	}

	// Inconclusive probe preserves confirmed health while clearing Healthy/Down.
	t2 := t0.Add(30 * time.Second)
	h.RecordUnknown("dns timeout", t2)
	if h.Healthy() || h.Down(t2.Add(time.Hour), time.Second) {
		t.Fatalf("unknown health must be neither healthy nor down: %+v", h)
	}
	snap := h.Snapshot()
	if !snap.OK || !snap.Unknown || snap.Since != t0 || snap.Checked != t1 ||
		snap.Latency != 25 || snap.Error != "" || snap.ProbeError != "dns timeout" || snap.ProbeChecked != t2 {
		t.Fatalf("unexpected snapshot during unknown period: %+v", snap)
	}

	// Confirmed success after an inconclusive period must restart Since so
	// unknown duration cannot satisfy upAfter hysteresis.
	t3 := t0.Add(90 * time.Second)
	h.Record(true, 10*time.Millisecond, "", t3)
	if !h.Healthy() || h.Since != t3 || h.ProbeErr != "" || !h.ProbeChecked.IsZero() {
		t.Fatalf("success after unknown did not restart Since or clear probe diagnostics: %+v", h)
	}

	// Transition to failure resets Since; Down requires exact downAfter duration.
	t4 := t3.Add(10 * time.Second)
	h.Record(false, 0, "dial timeout", t4)
	if h.Healthy() || h.Since != t4 || h.Err != "dial timeout" {
		t.Fatalf("after failure: %+v", h)
	}
	const downAfter = 30 * time.Second
	if h.Down(t4.Add(downAfter-time.Nanosecond), downAfter) {
		t.Fatal("reported down 1ns before downAfter")
	}
	if !h.Down(t4.Add(downAfter), downAfter) {
		t.Fatal("did not report down at exact downAfter")
	}
}

func TestPickPriorityAndHysteresis(t *testing.T) {
	const downAfter, upAfter = 30 * time.Second, time.Minute
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	ready := &Health{Known: true, OK: true, Since: now.Add(-upAfter)}
	warming := &Health{Known: true, OK: true, Since: now.Add(-upAfter + time.Nanosecond)}
	down := &Health{Known: true, Since: now.Add(-downAfter)}
	failing := &Health{Known: true, Since: now.Add(-downAfter + time.Nanosecond)}
	unknown := &Health{Known: true, OK: true, Unknown: true, Since: now.Add(-time.Hour)}

	cases := []struct {
		name  string
		chain []string
		cur   string
		hs    map[string]*Health
		want  string
	}{
		{"empty chain blocks", nil, "active", nil, model.TargetBlock},
		{"untested primary stays active", []string{"a", "b"}, "a", nil, "a"},
		{"removed active starts at chain head", []string{"a", "b"}, "removed", map[string]*Health{"b": ready}, "a"},
		{"removed active falls back when head is down", []string{"a", "b"}, "removed", map[string]*Health{"a": down, "b": warming}, "b"},
		{"stay on active 1ns before down threshold", []string{"a", "b"}, "a", map[string]*Health{"a": failing, "b": ready}, "a"},
		{"first responsive wins once active is down", []string{"a", "b", "c"}, "a", map[string]*Health{"a": down, "b": warming, "c": ready}, "b"},
		{"recently recovered higher priority wins immediately when active is down", []string{"a", "b", "c"}, "b", map[string]*Health{"a": warming, "b": down, "c": ready}, "a"},
		{"unknown success is not treated as responsive", []string{"a", "b"}, "a", map[string]*Health{"a": down, "b": unknown}, "a"},
		{"all down keeps active member", []string{"a", "b"}, "b", map[string]*Health{"a": down, "b": down}, "b"},
		{"terminal direct fallback is always responsive", []string{"a", "b", model.TargetDirect}, "b", map[string]*Health{"a": down, "b": down}, model.TargetDirect},
		{"wait 1ns before up threshold", []string{"a", "b"}, "b", map[string]*Health{"a": warming}, "b"},
		{"return to highest priority recovered member at up threshold", []string{"a", "b", "c"}, "c", map[string]*Health{"a": ready, "b": ready}, "a"},
		{"lower priority never preempts healthy active", []string{"a", "b", "c"}, "b", map[string]*Health{"c": ready}, "b"},
		{"direct above active preempts without sample", []string{model.TargetDirect, "b"}, "b", nil, model.TargetDirect},
		{"direct ignores failure record", []string{"a", model.TargetDirect}, model.TargetDirect, map[string]*Health{"a": warming, model.TargetDirect: down}, model.TargetDirect},
		{"duplicate active uses last position for higher prefix", []string{"a", "b", "a"}, "a", map[string]*Health{"b": ready}, "b"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Pick(tc.chain, tc.cur, tc.hs, now, downAfter, upAfter); got != tc.want {
				t.Fatalf("Pick(%v, %q) = %q, want %q", tc.chain, tc.cur, got, tc.want)
			}
		})
	}
}

func TestProbeMembersAndConnectionEnabled(t *testing.T) {
	if ProbeMembers(nil) != nil {
		t.Fatal("nil config should return nil members")
	}
	if ConnectionEnabled(nil, "a") {
		t.Fatal("nil config should not report any connection enabled")
	}
	cfg := &model.Config{
		Connections: []model.Connection{
			{ID: "wg"},
			{ID: "disabled", Disabled: true},
			{ID: "active-feed", Subscription: "on"},
			{ID: "paused-feed", Subscription: "off"},
		},
		Subscriptions: []model.Subscription{
			{ID: "on"},
			{ID: "off", Disabled: true},
		},
	}
	if got := ProbeMembers(cfg); !slices.Equal(got, []string{"wg", "active-feed"}) {
		t.Fatalf("ProbeMembers = %v, want [wg active-feed]", got)
	}
	for id, want := range map[string]bool{
		"wg":          true,
		"active-feed": true,
		"disabled":    false,
		"paused-feed": false,
		"missing":     false,
	} {
		if got := ConnectionEnabled(cfg, id); got != want {
			t.Errorf("ConnectionEnabled(%q) = %t, want %t", id, got, want)
		}
	}
}

func TestRestoreSubscriptionMember(t *testing.T) {
	if got := RestoreSubscriptionMember(model.SubscriptionManual, []string{"a", "b"}, []string{"c"}, "a", "b"); got != "b" {
		t.Fatalf("manual kept backup: got %q, want b", got)
	}
	if got := RestoreSubscriptionMember(model.SubscriptionManual, []string{"a", "b"}, []string{"c"}, "a", "c"); got != "a" {
		t.Fatalf("manual rejected non-order member: got %q, want a", got)
	}
	if got := RestoreSubscriptionMember(model.SubscriptionAuto, nil, []string{"x", "y"}, "x", "y"); got != "y" {
		t.Fatalf("auto kept valid member: got %q, want y", got)
	}
	if got := RestoreSubscriptionMember(model.SubscriptionAuto, nil, []string{"x", "y"}, "x", "gone"); got != "x" {
		t.Fatalf("auto fell back to first member: got %q, want x", got)
	}
	if got := RestoreSubscriptionMember(model.SubscriptionAuto, nil, nil, model.TargetBlock, "gone"); got != model.TargetBlock {
		t.Fatalf("auto empty members fallback: got %q, want %q", got, model.TargetBlock)
	}
}

func TestFormatDuration(t *testing.T) {
	if got := FormatDuration(45 * time.Second); got != "45 s" {
		t.Errorf("45s = %q, want %q", got, "45 s")
	}
	if got := FormatDuration(2*time.Minute + 5*time.Second); got != "2 min 5 s" {
		t.Errorf("2m5s = %q, want %q", got, "2 min 5 s")
	}
}
