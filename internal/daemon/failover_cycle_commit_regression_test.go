package daemon

import (
	"errors"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestFailoverCyclePublishesEligibleHealth(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	since := now.Add(-time.Minute)
	lastCheck := now.Add(-time.Second)
	old := &health{known: true, ok: true, since: since, checked: lastCheck, latency: 12 * time.Millisecond}
	disabled := &health{known: true, ok: true, since: since, checked: lastCheck}
	d := Daemon{
		cfg: &model.Config{Connections: []model.Connection{
			{ID: "previous"}, {ID: "new"}, {ID: "disabled", Disabled: true},
		}},
		health:      map[string]*health{"previous": old, "disabled": disabled},
		dnsRecovery: dnsRecovery{active: "stale", since: since},
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.commitProbeResultsLocked(map[string]probeResult{
		"previous": {unknown: true, err: errors.New("inconclusive")},
		"new":      {latency: 8 * time.Millisecond},
		"disabled": {err: errors.New("must not publish")},
		"removed":  {err: errors.New("must not publish")},
	}, now)

	_, status := d.failoverInfoLocked()
	if got := status["previous"]; !got.OK || !got.Unknown || got.Since != since || got.Checked != lastCheck ||
		got.Latency != 12 || got.Error != "" || got.ProbeError != "inconclusive" || got.ProbeChecked != now {
		t.Errorf("inconclusive cycle overwrote confirmed health or lost its diagnostic: %+v", got)
	}
	if got := status["new"]; !got.OK || got.Unknown || got.Since != now || got.Checked != now || got.Latency != 8 {
		t.Errorf("new confirmed health was not published: %+v", got)
	}
	if d.health["previous"] != old || d.health["disabled"] != disabled || disabled.checked != lastCheck ||
		len(d.health) != 3 || d.health["removed"] != nil {
		t.Errorf("cycle replaced existing health or admitted an ineligible connection")
	}
	if d.dnsRecovery != (dnsRecovery{}) {
		t.Errorf("normal cycle with no eligible DNS recovery chain retained a stale timer: %+v", d.dnsRecovery)
	}
}
