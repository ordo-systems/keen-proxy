package daemon

import (
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/failover"
)

// health tracks probe results and consecutive status duration for one connection.
// Its fields remain unexported in package daemon to preserve existing callers
// while all state transition and hysteresis rules delegate to internal/runtime/failover.
type health struct {
	ok           bool
	known        bool
	unknown      bool      // latest probe was inconclusive (for example, probe DNS failed)
	since        time.Time // start of the current uninterrupted confirmed success or failure period
	checked      time.Time
	latency      time.Duration
	err          string
	probeErr     string
	probeChecked time.Time
}

func (h *health) toFailover() failover.Health {
	return failover.Health{
		OK:           h.ok,
		Known:        h.known,
		Unknown:      h.unknown,
		Since:        h.since,
		Checked:      h.checked,
		Latency:      h.latency,
		Err:          h.err,
		ProbeErr:     h.probeErr,
		ProbeChecked: h.probeChecked,
	}
}

func (h *health) fromFailover(fh failover.Health) {
	h.ok = fh.OK
	h.known = fh.Known
	h.unknown = fh.Unknown
	h.since = fh.Since
	h.checked = fh.Checked
	h.latency = fh.Latency
	h.err = fh.Err
	h.probeErr = fh.ProbeErr
	h.probeChecked = fh.ProbeChecked
}

func (h *health) record(ok bool, latency time.Duration, err string, now time.Time) {
	fh := h.toFailover()
	fh.Record(ok, latency, err, now)
	h.fromFailover(fh)
}

func (h *health) recordUnknown(err string, now time.Time) {
	fh := h.toFailover()
	fh.RecordUnknown(err, now)
	h.fromFailover(fh)
}

func (h *health) healthy() bool {
	if h == nil {
		return false
	}
	fh := h.toFailover()
	return fh.Healthy()
}

func (h *health) down(now time.Time, downAfter time.Duration) bool {
	if h == nil {
		return false
	}
	fh := h.toFailover()
	return fh.Down(now, downAfter)
}

func pick(chain []string, cur string, hs map[string]*health, now time.Time, downAfter, upAfter time.Duration) string {
	return failover.PickWith(chain, cur, func(id string) failover.Health {
		if h := hs[id]; h != nil {
			return h.toFailover()
		}
		return failover.Health{}
	}, now, downAfter, upAfter)
}
