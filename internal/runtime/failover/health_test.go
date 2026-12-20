package failover

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestHealthTransitionsAndHysteresis(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	var nilHealth *Health
	require.False(t, nilHealth.Healthy(), "nil Health must not report healthy")
	require.False(t, nilHealth.Down(t0, 0), "nil Health must not report down")
	require.False(t, nilHealth.HasSample(), "nil Health must not report sampled")

	h := &Health{}
	require.False(t, h.Healthy(), "zero Health must not report healthy")
	require.False(t, h.Down(t0, 0), "zero Health must not report down")
	require.False(t, h.HasSample(), "zero Health must not report sampled")

	// First confirmed success establishes Since and clears unknown state.
	h.Record(true, 15*time.Millisecond, "", t0)
	require.True(t, h.Healthy(), "after first success: %+v", h)
	require.False(t, h.Down(t0, 0), "after first success: %+v", h)
	require.True(t, h.HasSample(), "after first success: %+v", h)
	require.Equal(t, t0, h.Since, "after first success: %+v", h)
	require.Equal(t, t0, h.Checked, "after first success: %+v", h)

	// Consecutive success preserves Since and updates Checked/Latency.
	t1 := t0.Add(20 * time.Second)
	h.Record(true, 25*time.Millisecond, "", t1)
	require.True(t, h.Healthy(), "consecutive success: %+v", h)
	require.Equal(t, t0, h.Since, "consecutive success mutated Since unexpectedly: %+v", h)
	require.Equal(t, t1, h.Checked, "consecutive success: %+v", h)
	require.Equal(t, 25*time.Millisecond, h.Latency, "consecutive success: %+v", h)

	// Inconclusive probe preserves confirmed health while clearing Healthy/Down.
	t2 := t0.Add(30 * time.Second)
	h.RecordUnknown("dns timeout", t2)
	require.False(t, h.Healthy(), "unknown health must be neither healthy nor down: %+v", h)
	require.False(t, h.Down(t2.Add(time.Hour), time.Second), "unknown health must be neither healthy nor down: %+v", h)
	snap := h.Snapshot()
	require.True(t, snap.OK, "unexpected snapshot during unknown period: %+v", snap)
	require.True(t, snap.Unknown, "unexpected snapshot during unknown period: %+v", snap)
	require.Equal(t, t0, snap.Since, "unexpected snapshot during unknown period: %+v", snap)
	require.Equal(t, t1, snap.Checked, "unexpected snapshot during unknown period: %+v", snap)
	require.Equal(t, int64(25), snap.Latency, "unexpected snapshot during unknown period: %+v", snap)
	require.Empty(t, snap.Error, "unexpected snapshot during unknown period: %+v", snap)
	require.Equal(t, "dns timeout", snap.ProbeError, "unexpected snapshot during unknown period: %+v", snap)
	require.Equal(t, t2, snap.ProbeChecked, "unexpected snapshot during unknown period: %+v", snap)

	// Confirmed success after an inconclusive period must restart Since so
	// unknown duration cannot satisfy upAfter hysteresis.
	t3 := t0.Add(90 * time.Second)
	h.Record(true, 10*time.Millisecond, "", t3)
	require.True(t, h.Healthy(), "success after unknown: %+v", h)
	require.Equal(t, t3, h.Since, "success after unknown did not restart Since: %+v", h)
	require.Empty(t, h.ProbeErr, "success after unknown did not clear probe diagnostics: %+v", h)
	require.True(t, h.ProbeChecked.IsZero(), "success after unknown did not clear probe diagnostics: %+v", h)

	// Transition to failure resets Since; Down requires exact downAfter duration.
	t4 := t3.Add(10 * time.Second)
	h.Record(false, 0, "dial timeout", t4)
	require.False(t, h.Healthy(), "after failure: %+v", h)
	require.Equal(t, t4, h.Since, "after failure: %+v", h)
	require.Equal(t, "dial timeout", h.Err, "after failure: %+v", h)
	const downAfter = 30 * time.Second
	require.False(t, h.Down(t4.Add(downAfter-time.Nanosecond), downAfter), "reported down 1ns before downAfter")
	require.True(t, h.Down(t4.Add(downAfter), downAfter), "did not report down at exact downAfter")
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
			got := Pick(tc.chain, tc.cur, tc.hs, now, downAfter, upAfter)
			require.Equal(t, tc.want, got, "Pick(%v, %q)", tc.chain, tc.cur)
		})
	}
}

func TestProbeMembersAndConnectionEnabled(t *testing.T) {
	require.Nil(t, ProbeMembers(nil), "nil config should return nil members")
	require.False(t, ConnectionEnabled(nil, "a"), "nil config should not report any connection enabled")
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
	require.Equal(t, []string{"wg", "active-feed"}, ProbeMembers(cfg))
	for id, want := range map[string]bool{
		"wg":          true,
		"active-feed": true,
		"disabled":    false,
		"paused-feed": false,
		"missing":     false,
	} {
		assert.Equal(t, want, ConnectionEnabled(cfg, id), "ConnectionEnabled(%q)", id)
	}
}

func TestRestoreSubscriptionMember(t *testing.T) {
	require.Equal(t, "b", RestoreSubscriptionMember(model.SubscriptionManual, []string{"a", "b"}, []string{"c"}, "a", "b"), "manual kept backup")
	require.Equal(t, "a", RestoreSubscriptionMember(model.SubscriptionManual, []string{"a", "b"}, []string{"c"}, "a", "c"), "manual rejected non-order member")
	require.Equal(t, "y", RestoreSubscriptionMember(model.SubscriptionAuto, nil, []string{"x", "y"}, "x", "y"), "auto kept valid member")
	require.Equal(t, "x", RestoreSubscriptionMember(model.SubscriptionAuto, nil, []string{"x", "y"}, "x", "gone"), "auto fell back to first member")
	require.Equal(t, model.TargetBlock, RestoreSubscriptionMember(model.SubscriptionAuto, nil, nil, model.TargetBlock, "gone"), "auto empty members fallback")
}

func TestFormatDuration(t *testing.T) {
	assert.Equal(t, "45 s", FormatDuration(45*time.Second))
	assert.Equal(t, "2 min 5 s", FormatDuration(2*time.Minute+5*time.Second))
}
