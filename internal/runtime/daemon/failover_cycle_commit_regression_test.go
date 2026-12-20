package daemon

import (
	"errors"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	assert.NotContains(t, status, "unprobed", "unprobed connection gained status: %+v", status)
	assert.Len(t, status, 3, "status: %+v", status)
	prev := status["previous"]
	assert.True(t, prev.OK, "inconclusive cycle overwrote confirmed health: %+v", prev)
	assert.True(t, prev.Unknown, "inconclusive cycle lost unknown flag: %+v", prev)
	assert.Equal(t, since, prev.Since, "inconclusive cycle overwrote since: %+v", prev)
	assert.Equal(t, lastCheck, prev.Checked, "inconclusive cycle overwrote checked: %+v", prev)
	assert.Equal(t, int64(12), prev.Latency, "inconclusive cycle overwrote latency: %+v", prev)
	assert.Empty(t, prev.Error, "inconclusive cycle overwrote error: %+v", prev)
	assert.Equal(t, "inconclusive", prev.ProbeError, "inconclusive cycle lost diagnostic: %+v", prev)
	assert.Equal(t, now, prev.ProbeChecked, "inconclusive cycle lost probe timestamp: %+v", prev)
	added := status["new"]
	assert.True(t, added.OK, "new confirmed health was not published: %+v", added)
	assert.False(t, added.Unknown, "new confirmed health was not published: %+v", added)
	assert.Equal(t, now, added.Since, "new confirmed health was not published: %+v", added)
	assert.Equal(t, now, added.Checked, "new confirmed health was not published: %+v", added)
	assert.Equal(t, int64(8), added.Latency, "new confirmed health was not published: %+v", added)
	assert.Same(t, old, d.failover.healthLocked("previous"), "cycle replaced existing health")
	assert.Same(t, disabled, d.failover.healthLocked("disabled"), "cycle replaced disabled health")
	assert.Equal(t, lastCheck, disabled.checked, "cycle updated disabled health")
	assert.Len(t, d.failover.health, 3, "cycle admitted an ineligible connection")
	assert.Nil(t, d.failover.healthLocked("removed"), "cycle admitted removed connection")
	assert.Nil(t, d.failover.healthLocked("unprobed"), "cycle admitted unprobed connection")
	assert.Equal(t, dnsRecovery{}, d.failover.dnsRecovery, "normal cycle with no eligible DNS recovery chain retained a stale timer")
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
				require.Len(t, tt.results, len(members), "control results = %v, probeMembers = %v", tt.results, members)
				for _, id := range members {
					require.Contains(t, tt.results, id, "control result missing probe member %q", id)
				}
			}
			d.mu.Lock()
			d.commitProbeResultsLocked(tt.results, tt.probe, now)
			d.mu.Unlock()

			assert.Equal(t, dnsRecovery{active: "a", since: now}, d.failover.dnsRecovery, "want normal active failure")
			assert.Len(t, d.failover.health, tt.wantHealth, "health = %+v", d.failover.health)
			if h := d.failover.healthLocked("a"); assert.NotNil(t, h, "health = %+v", d.failover.health) {
				assert.True(t, h.known)
				assert.False(t, h.ok)
				assert.Equal(t, now, h.checked)
			}
			assert.Nil(t, d.failover.healthLocked("feed-off"), "ineligible recovery evidence published health: %+v", d.failover.health)
			assert.Nil(t, d.failover.healthLocked("removed"), "ineligible recovery evidence published health: %+v", d.failover.health)
			if tt.validMembers {
				assert.NotNil(t, d.failover.healthLocked("feed-on"), "eligible feed control was not published")
			}
		})
	}
}
