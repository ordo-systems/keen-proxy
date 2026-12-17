package daemon

import (
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// health tracks probe results and consecutive status duration for one connection.
type health struct {
	ok      bool
	known   bool
	unknown bool      // latest probe was inconclusive (for example, probe DNS failed)
	since   time.Time // start of the current uninterrupted confirmed success or failure period
	checked time.Time
	latency time.Duration
	err     string
	// probeErr records the latest inconclusive probe diagnostic separately from
	// the last confirmed health result.
	probeErr     string
	probeChecked time.Time
}

// record updates the latest confirmed result, restarting the duration on status
// changes or after an inconclusive period so unknown time never satisfies
// failover hysteresis.
func (h *health) record(ok bool, latency time.Duration, err string, now time.Time) {
	if !h.known || h.unknown || h.ok != ok {
		h.since = now
	}
	h.known, h.ok, h.unknown, h.checked, h.latency, h.err = true, ok, false, now, latency, err
	h.probeErr, h.probeChecked = "", time.Time{}
}

// recordUnknown marks the latest probe cycle as inconclusive without altering
// the last confirmed health result.
func (h *health) recordUnknown(err string, now time.Time) {
	h.unknown = true
	h.probeErr = err
	h.probeChecked = now
}

// healthy reports a confirmed responsive connection.
func (h *health) healthy() bool {
	return h != nil && h.known && !h.unknown && h.ok
}

// down reports sustained confirmed failure for downAfter; untested and unknown
// connections remain usable.
func (h *health) down(now time.Time, downAfter time.Duration) bool {
	return h != nil && h.known && !h.unknown && !h.ok && now.Sub(h.since) >= downAfter
}

// pick applies failover hysteresis. A usable active member yields to a higher
// priority only after upAfter of confirmed success. Once active has failed for
// downAfter, choose the first currently responsive member; keep active if none
// respond.
func pick(chain []string, cur string, hs map[string]*health, now time.Time, downAfter, upAfter time.Duration) string {
	if len(chain) == 0 {
		return model.TargetBlock
	}
	ci := 0
	for i, m := range slices.Backward(chain) {
		if m == cur {
			ci = i
			break
		}
	}
	cur = chain[ci]
	if cur != model.TargetDirect && hs[cur].down(now, downAfter) {
		return pickResponsiveFallback(chain, cur, hs)
	}
	return pickRecoveredFallback(chain[:ci], cur, hs, now, upAfter)
}

// pickRecoveredFallback considers only members above the usable active member.
func pickRecoveredFallback(higher []string, cur string, hs map[string]*health, now time.Time, upAfter time.Duration) string {
	for _, m := range higher {
		if h := hs[m]; m == model.TargetDirect || (h.healthy() && now.Sub(h.since) >= upAfter) {
			return m
		}
	}
	return cur
}

// pickResponsiveFallback searches the whole chain once active is confirmed
// down. The failed active member cannot qualify as responsive.
func pickResponsiveFallback(chain []string, cur string, hs map[string]*health) string {
	for _, m := range chain {
		if m == model.TargetDirect || hs[m].healthy() {
			return m
		}
	}
	return cur
}
