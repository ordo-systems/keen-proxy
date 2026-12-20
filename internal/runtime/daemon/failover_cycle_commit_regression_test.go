package daemon

import (
	"errors"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

func TestFailoverCyclePublishesEligibleHealth(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	since := now.Add(-time.Minute)
	lastCheck := now.Add(-time.Second)
	old := &health{known: true, ok: true, since: since, checked: lastCheck, latency: 12 * time.Millisecond}
	disabled := &health{known: true, ok: true, since: since, checked: lastCheck}
	d := Daemon{
		cfg: &model.Config{Connections: []model.Connection{
			{ID: "previous"}, {ID: "new"}, {ID: "unprobed"}, {ID: "disabled", Disabled: true},
		}},
		failover: failoverRuntime{
			health:      map[string]*health{"previous": old, "disabled": disabled},
			dnsRecovery: dnsRecovery{active: "stale", since: since},
		},
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.commitProbeResultsLocked(map[string]probeResult{
		"previous": {unknown: true, err: errors.New("inconclusive")},
		"new":      {latency: 8 * time.Millisecond},
		"disabled": {err: errors.New("must not publish")},
		"removed":  {err: errors.New("must not publish")},
	}, "", now)

	_, status := d.failoverInfoLocked()
	if _, ok := status["unprobed"]; ok || len(status) != 3 {
		t.Errorf("unprobed connection gained status: %+v", status)
	}
	if got := status["previous"]; !got.OK || !got.Unknown || got.Since != since || got.Checked != lastCheck ||
		got.Latency != 12 || got.Error != "" || got.ProbeError != "inconclusive" || got.ProbeChecked != now {
		t.Errorf("inconclusive cycle overwrote confirmed health or lost its diagnostic: %+v", got)
	}
	if got := status["new"]; !got.OK || got.Unknown || got.Since != now || got.Checked != now || got.Latency != 8 {
		t.Errorf("new confirmed health was not published: %+v", got)
	}
	if d.failover.healthLocked("previous") != old || d.failover.healthLocked("disabled") != disabled || disabled.checked != lastCheck ||
		len(d.failover.health) != 3 || d.failover.healthLocked("removed") != nil || d.failover.healthLocked("unprobed") != nil {
		t.Errorf("cycle replaced existing health or admitted an ineligible connection")
	}
	if d.failover.dnsRecovery != (dnsRecovery{}) {
		t.Errorf("normal cycle with no eligible DNS recovery chain retained a stale timer: %+v", d.failover.dnsRecovery)
	}
}

func commitRecoveryFixture(revision string, stale time.Time) *Daemon {
	return &Daemon{
		cfg: &model.Config{
			Revision: revision,
			DNS:      model.DNS{Route: "connection", Connection: "a"},
			Failover: model.Failover{DownAfter: 60, UpAfter: 120},
			Connections: []model.Connection{
				{ID: "a"}, {ID: "feed-on", Subscription: "on"}, {ID: "feed-off", Subscription: "off"},
			},
			Subscriptions: []model.Subscription{{ID: "on"}, {ID: "off", Disabled: true}},
		},
		failover: failoverRuntime{
			chains:      []compile.FailoverChain{{ID: "a", Tag: "fallback-a", Chain: []string{"a", "feed-on"}}},
			active:      map[string]string{"a": "a"},
			health:      map[string]*health{},
			allDown:     map[string]bool{},
			dnsRecovery: dnsRecovery{active: "stale", since: stale},
		},
	}
}

func TestFailoverCycleCommitRecoveryEvidence(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	stale := now.Add(-time.Minute)
	filtered := map[string]probeResult{
		"a":        {err: errors.New("dial failed")},
		"feed-off": {unknown: true, err: errors.New("disabled feed"), recovery: recoveryReached},
		"removed":  {unknown: true, err: errors.New("removed"), recovery: recoveryFailed},
	}
	for _, tt := range []struct {
		name, current, probe string
		results              map[string]probeResult
		wantHealth           int
		validMembers         bool
	}{
		{"changed_revision_filters", "runtime:2", "runtime:1", filtered, 1, false},
		{"empty_probe_against_known", "runtime:2", "", filtered, 1, false},
		{"matching_revision_eligible_control", "runtime:3", "runtime:3", map[string]probeResult{
			"a": {err: errors.New("dial failed")}, "feed-on": {latency: 4 * time.Millisecond},
		}, 2, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := commitRecoveryFixture(tt.current, stale)
			if tt.validMembers {
				members := probeMembers(d.cfg)
				if len(members) != len(tt.results) {
					t.Fatalf("control results = %v, probeMembers = %v", tt.results, members)
				}
				for _, id := range members {
					if _, ok := tt.results[id]; !ok {
						t.Fatalf("control result missing probe member %q", id)
					}
				}
			}
			d.mu.Lock()
			d.commitProbeResultsLocked(tt.results, tt.probe, now)
			d.mu.Unlock()

			if d.failover.dnsRecovery != (dnsRecovery{active: "a", since: now}) {
				t.Errorf("timer = %+v, want normal active failure", d.failover.dnsRecovery)
			}
			if h := d.failover.healthLocked("a"); len(d.failover.health) != tt.wantHealth || h == nil || !h.known || h.ok || h.checked != now {
				t.Errorf("health = %+v, want %d with confirmed active failure", d.failover.health, tt.wantHealth)
			}
			if d.failover.healthLocked("feed-off") != nil || d.failover.healthLocked("removed") != nil {
				t.Errorf("ineligible recovery evidence published health: %+v", d.failover.health)
			}
			if tt.validMembers && d.failover.healthLocked("feed-on") == nil {
				t.Error("eligible feed control was not published")
			}
		})
	}
}
