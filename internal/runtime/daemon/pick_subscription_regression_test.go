package daemon

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

func TestPickSubscriptionRegression(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	const (
		ms   = time.Millisecond
		down = time.Minute
		up   = 2 * time.Minute
	)
	confirmed := func(ok bool, latency, age time.Duration) *health {
		h := &health{}
		h.record(ok, latency, "", now.Add(-age))
		return h
	}
	oldFailure := confirmed(false, 0, 3*down)
	current := confirmed(true, 120*ms, 0)
	fast := confirmed(true, 40*ms, 0)
	unknownSuccess := confirmed(true, ms, 3*up)
	unknownSuccess.recordUnknown("synthetic inconclusive result", now)
	unknownFailure := confirmed(false, 0, 3*down)
	unknownFailure.recordUnknown("synthetic inconclusive result", now)

	auto := compile.SubscriptionChain{Mode: model.SubscriptionAuto, Members: []string{"a", "b", "c"}}
	reversed := compile.SubscriptionChain{Mode: model.SubscriptionAuto, Members: []string{"a", "c", "b"}}
	manual := compile.SubscriptionChain{Mode: model.SubscriptionManual, Members: []string{"a", "b", "c"}, Selected: "b"}
	missing := compile.SubscriptionChain{Mode: model.SubscriptionManual, Members: []string{"a"}, Selected: "missing"}
	ordered := compile.SubscriptionChain{
		Mode: model.SubscriptionManual, Members: []string{"a", "b", "c"}, Selected: "b", ManualOrder: []string{"b", "c", "a"},
	}
	// Configured but disabled backups appear in neither enabled list.
	singleton := compile.SubscriptionChain{
		Mode: model.SubscriptionManual, Members: []string{"a", "b"}, Selected: "b", ManualOrder: []string{"b"},
	}

	for _, tt := range []struct {
		name  string
		chain compile.SubscriptionChain
		cur   string
		hs    map[string]*health
		want  string
	}{
		{"empty blocks", compile.SubscriptionChain{}, "a", map[string]*health{"a": fast}, model.TargetBlock},
		{"leading block stays blocked", compile.SubscriptionChain{Members: []string{model.TargetBlock, "a"}}, "a", map[string]*health{"a": fast}, model.TargetBlock},
		{"manual pins selected despite failure", manual, "a", map[string]*health{"a": fast, "b": oldFailure}, "b"},
		{"invalid manual selection blocks", missing, "a", map[string]*health{"a": fast}, model.TargetBlock},
		{"manual order supersedes member order and latency", ordered, "b", map[string]*health{"a": fast, "b": oldFailure, "c": current}, "c"},
		{"manual singleton pins selected with all backups disabled", singleton, "retired", map[string]*health{"a": fast, "b": oldFailure}, "b"},
		{"manual absent current starts at primary", ordered, "missing", map[string]*health{"a": fast}, "b"},
		{"manual just below down threshold stays", ordered, "b", map[string]*health{"b": confirmed(false, 0, down-1), "c": fast}, "b"},
		{"manual exact down threshold falls back", ordered, "b", map[string]*health{"b": confirmed(false, 0, down), "c": fast}, "c"},
		{"manual just below up threshold stays", ordered, "c", map[string]*health{"b": confirmed(true, 40*ms, up-1), "c": current}, "c"},
		{"manual exact up threshold returns to primary", ordered, "c", map[string]*health{"b": confirmed(true, 200*ms, up), "c": current}, "b"},
		{"manual inconclusive primary does not recover", ordered, "c", map[string]*health{"b": unknownSuccess, "c": current}, "c"},
		{"empty current starts at first member", auto, "", nil, "a"},
		{"removed current starts at first member before comparing", auto, "gone", map[string]*health{"a": current, "b": fast, "gone": fast}, "b"},
		{"nonmember health does not qualify", auto, "a", map[string]*health{"a": current, "gone": fast}, "a"},
		{"healthy active can be the fastest", auto, "a", map[string]*health{"a": fast, "b": current}, "a"},
		{"last healthy candidate can beat earlier candidates", auto, "a", map[string]*health{"a": current, "b": fast, "c": confirmed(true, 20*ms, 0)}, "c"},
		{"equal fastest keeps first by member order", auto, "a", map[string]*health{"a": current, "b": fast, "c": fast}, "b"},
		{"reversing tied members reverses winner", reversed, "a", map[string]*health{"a": oldFailure, "b": fast, "c": fast}, "c"},
		{"tie with healthy current does not flap", auto, "c", map[string]*health{"a": fast, "c": fast}, "c"},
		{"exact latency ratio does not switch", auto, "a", map[string]*health{"a": current, "b": confirmed(true, 60*ms, 0)}, "a"},
		{"just beyond latency ratio switches immediately", auto, "a", map[string]*health{"a": current, "b": confirmed(true, 60*ms-1, 0)}, "b"},
		{"exact absolute margin does not switch", auto, "a", map[string]*health{"a": confirmed(true, 70*ms, 0), "b": confirmed(true, 20*ms, 0)}, "a"},
		{"just beyond absolute margin switches", auto, "a", map[string]*health{"a": confirmed(true, 70*ms+1, 0), "b": confirmed(true, 20*ms, 0)}, "b"},
		{"zero latency is responsive", auto, "a", map[string]*health{"a": current, "b": confirmed(true, 0, 0)}, "b"},
		{"auto just below down threshold stays", auto, "a", map[string]*health{"a": confirmed(false, 0, down-1), "b": fast}, "a"},
		{"auto exact down threshold switches without an up wait", auto, "a", map[string]*health{"a": confirmed(false, 0, down), "b": fast}, "b"},
		{"all down keeps nonfirst current", auto, "b", map[string]*health{"a": oldFailure, "b": oldFailure}, "b"},
		{"unprobed current stays despite responsive peer", auto, "a", map[string]*health{"b": fast}, "a"},
		{"unconfirmed current stays despite responsive peer", auto, "a", map[string]*health{"a": {}, "b": fast}, "a"},
		{"inconclusive after success keeps current", auto, "a", map[string]*health{"a": unknownSuccess, "b": fast}, "a"},
		{"inconclusive after sustained failure keeps current", auto, "a", map[string]*health{"a": unknownFailure, "b": fast}, "a"},
		{"inconclusive faster peer is ineligible", auto, "a", map[string]*health{"a": current, "b": unknownSuccess, "c": fast}, "c"},
		{"only inconclusive backups keeps failed current", auto, "a", map[string]*health{"a": oldFailure, "b": unknownSuccess}, "a"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, pickSubscription(tt.chain, tt.cur, tt.hs, now, down, up), "selected")
		})
	}
}

func TestPickSubscriptionRegressionPreservesInputs(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	members := []string{"slow", "fast", "member-tail"}
	order := []string{"slow", "fast", "order-tail"}
	slow, fast := &health{}, &health{}
	slow.record(true, 200*time.Millisecond, "", now.Add(-time.Hour))
	fast.record(true, 20*time.Millisecond, "", now.Add(-time.Hour))
	slowBefore, fastBefore := *slow, *fast
	hs := map[string]*health{"slow": slow, "fast": fast}

	chain := compile.SubscriptionChain{Mode: model.SubscriptionAuto, Members: members[:2]}
	assert.Equal(t, "fast", pickSubscription(chain, "slow", hs, now, time.Minute, time.Minute), "auto selected")
	chain.Mode, chain.ManualOrder = model.SubscriptionManual, order[:2]
	assert.Equal(t, "slow", pickSubscription(chain, "fast", hs, now, time.Minute, time.Minute), "manual selected")
	assert.Equal(t, []string{"slow", "fast", "member-tail"}, members, "caller-owned members backing array changed")
	assert.Equal(t, []string{"slow", "fast", "order-tail"}, order, "caller-owned order backing array changed")
	assert.Len(t, hs, 2, "caller-owned health map changed")
	assert.Same(t, slow, hs["slow"], "caller-owned slow health pointer changed")
	assert.Same(t, fast, hs["fast"], "caller-owned fast health pointer changed")
	assert.Equal(t, slowBefore, *slow, "caller-owned slow probe record changed")
	assert.Equal(t, fastBefore, *fast, "caller-owned fast probe record changed")
}
