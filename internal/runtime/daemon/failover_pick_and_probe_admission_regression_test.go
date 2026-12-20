package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestFailoverPickPriorityRegression(t *testing.T) {
	const downAfter, upAfter = 30 * time.Second, time.Minute
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ready := &health{known: true, ok: true, since: now.Add(-upAfter)}
	warming := &health{known: true, ok: true, since: now.Add(-upAfter + time.Nanosecond)}
	down := &health{known: true, since: now.Add(-downAfter)}
	failing := &health{known: true, since: now.Add(-downAfter + time.Nanosecond)}
	unknown := &health{known: true, ok: true, unknown: true, since: now.Add(-time.Hour)}
	for _, tt := range []struct {
		name  string
		chain []string
		cur   string
		hs    map[string]*health
		want  string
	}{
		{"empty chain blocks", nil, "active", nil, model.TargetBlock},
		{"removed active starts at first member", []string{"a", "b"}, "removed", map[string]*health{"b": ready}, "a"},
		{"removed active tests the default for failure", []string{"a", "b"}, "removed", map[string]*health{"a": down, "b": warming}, "b"},
		{"one nanosecond before down threshold", []string{"a", "b"}, "a", map[string]*health{"a": failing, "b": ready}, "a"},
		{"first responsive wins at down threshold", []string{"a", "b", "c"}, "a", map[string]*health{"a": down, "b": warming, "c": ready}, "b"},
		{"unknown success is not responsive", []string{"a", "b", "c"}, "a", map[string]*health{"a": down, "b": unknown}, "a"},
		{"first recovered wins at up threshold", []string{"a", "b", "c"}, "c", map[string]*health{"a": ready, "b": ready}, "a"},
		{"keep waiting one nanosecond before up threshold", []string{"a", "b"}, "b", map[string]*health{"a": warming}, "b"},
		{"lower priority cannot preempt", []string{"a", "b", "c"}, "b", map[string]*health{"c": ready}, "b"},
		{"direct can preempt without a health sample", []string{model.TargetDirect, "b"}, "b", nil, model.TargetDirect},
		{"direct remains usable despite a failure record", []string{"a", model.TargetDirect}, model.TargetDirect, map[string]*health{"a": warming, model.TargetDirect: down}, model.TargetDirect},
		{"last matching active position defines priority prefix", []string{"a", "b", "a"}, "a", map[string]*health{"b": ready}, "b"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := pick(tt.chain, tt.cur, tt.hs, now, downAfter, upAfter); got != tt.want {
				t.Fatalf("selected %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFailoverProbeAdmissionRegression(t *testing.T) {
	// No engine, resolver, or socket is started. An intentionally stale target
	// distinguishes the connection-admission error from a DNS diagnostic.
	d := &Daemon{failoverRuntime: failoverRuntime{probeTargetGeneration: 2}}
	target := probeTarget{rawURL: "http://probe.invalid/", host: "probe.invalid", generation: 1}
	d.live.Store(&model.Config{
		Connections: []model.Connection{
			{ID: "offline"},
			{ID: "disabled", Disabled: true},
			{ID: "paused", Subscription: "feed"},
		},
		Subscriptions: []model.Subscription{{ID: "feed", Disabled: true}},
	})
	for _, id := range []string{"offline", "disabled", "paused", "not-configured"} {
		t.Run(id, func(t *testing.T) {
			latency, err := d.probeTarget(context.Background(), id, target)
			if latency != 0 || err == nil || err.Error() != "connection is not running" {
				t.Fatalf("rejected probe: latency=%s, err=%v; want connection-not-running diagnostic and no latency", latency, err)
			}
		})
	}
}
