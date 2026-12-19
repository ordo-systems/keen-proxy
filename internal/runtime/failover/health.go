package failover

import (
	"fmt"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// Info exposes fallback chain selection to the UI.
type Info struct {
	Active string   `json:"active"` // logical selection, not necessarily used by every selector when Error is set
	Chain  []string `json:"chain"`
	Error  string   `json:"error,omitempty"`
}

// ConnHealth exposes the latest HTTP reachability probe through a connection.
type ConnHealth struct {
	OK           bool      `json:"ok"`
	Unknown      bool      `json:"unknown,omitempty"`
	Checked      time.Time `json:"checked"`
	Since        time.Time `json:"since"` // start of the current health state
	Latency      int64     `json:"latency_ms"`
	Error        string    `json:"error,omitempty"`
	ProbeError   string    `json:"probe_error,omitempty"`
	ProbeChecked time.Time `json:"probe_checked,omitempty"`
}

// Health tracks probe results and consecutive status duration for one connection.
type Health struct {
	OK      bool
	Known   bool
	Unknown bool      // latest probe was inconclusive (for example, probe DNS failed)
	Since   time.Time // start of the current uninterrupted confirmed success or failure period
	Checked time.Time
	Latency time.Duration
	Err     string
	// ProbeErr records the latest inconclusive probe diagnostic separately from
	// the last confirmed health result.
	ProbeErr     string
	ProbeChecked time.Time
}

// Record updates the latest confirmed result, restarting the duration on status
// changes or after an inconclusive period so unknown time never satisfies
// failover hysteresis.
func (h *Health) Record(ok bool, latency time.Duration, err string, now time.Time) {
	if !h.Known || h.Unknown || h.OK != ok {
		h.Since = now
	}
	h.Known, h.OK, h.Unknown, h.Checked, h.Latency, h.Err = true, ok, false, now, latency, err
	h.ProbeErr, h.ProbeChecked = "", time.Time{}
}

// RecordUnknown marks the latest probe cycle as inconclusive without altering
// the last confirmed health result.
func (h *Health) RecordUnknown(err string, now time.Time) {
	h.Unknown = true
	h.ProbeErr = err
	h.ProbeChecked = now
}

// Healthy reports a confirmed responsive connection.
func (h *Health) Healthy() bool {
	return h != nil && h.Known && !h.Unknown && h.OK
}

// Down reports sustained confirmed failure for downAfter; untested and unknown
// connections remain usable.
func (h *Health) Down(now time.Time, downAfter time.Duration) bool {
	return h != nil && h.Known && !h.Unknown && !h.OK && now.Sub(h.Since) >= downAfter
}

// HasSample reports whether at least one confirmed or inconclusive probe result
// has been recorded.
func (h *Health) HasSample() bool {
	return h != nil && (h.Known || h.Unknown)
}

// Snapshot converts the internal health state into the public ConnHealth DTO.
func (h *Health) Snapshot() ConnHealth {
	return ConnHealth{
		OK:           h.OK,
		Unknown:      h.Unknown,
		Checked:      h.Checked,
		Since:        h.Since,
		Latency:      h.Latency.Milliseconds(),
		Error:        h.Err,
		ProbeError:   h.ProbeErr,
		ProbeChecked: h.ProbeChecked,
	}
}

// Pick applies failover hysteresis. A usable active member yields to a higher
// priority only after upAfter of confirmed success. Once active has failed for
// downAfter, choose the first currently responsive member; keep active if none
// respond.
func Pick(chain []string, cur string, hs map[string]*Health, now time.Time, downAfter, upAfter time.Duration) string {
	return PickWith(chain, cur, func(m string) Health {
		if h := hs[m]; h != nil {
			return *h
		}
		return Health{}
	}, now, downAfter, upAfter)
}

// PickWith applies the same hysteresis rules as Pick while sourcing health
// records through lookup, so callers can supply state without building a map.
// A zero Health is treated like a missing record.
func PickWith(chain []string, cur string, lookup func(string) Health, now time.Time, downAfter, upAfter time.Duration) string {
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
	if cur != model.TargetDirect {
		h := lookup(cur)
		if h.Down(now, downAfter) {
			return pickResponsiveFallback(chain, cur, lookup)
		}
	}
	return pickRecoveredFallback(chain[:ci], cur, lookup, now, upAfter)
}

// pickRecoveredFallback considers only members above the usable active member.
func pickRecoveredFallback(higher []string, cur string, lookup func(string) Health, now time.Time, upAfter time.Duration) string {
	for _, m := range higher {
		h := lookup(m)
		if m == model.TargetDirect || (h.Healthy() && now.Sub(h.Since) >= upAfter) {
			return m
		}
	}
	return cur
}

// pickResponsiveFallback searches the whole chain once active is confirmed
// down. The failed active member cannot qualify as responsive.
func pickResponsiveFallback(chain []string, cur string, lookup func(string) Health) string {
	for _, m := range chain {
		h := lookup(m)
		if m == model.TargetDirect || h.Healthy() {
			return m
		}
	}
	return cur
}

// ConnectionProbeEligible reports whether a configured connection can be
// probed and have probe results committed.
func ConnectionProbeEligible(cfg *model.Config, cn *model.Connection) bool {
	return !cn.Disabled && !cfg.FeedDisabled(cn.Subscription)
}

// ProbeMembers returns all enabled connection IDs, including standalone
// profiles so UI health does not depend on failover configuration.
func ProbeMembers(cfg *model.Config) []string {
	if cfg == nil {
		return nil
	}
	ids := make([]string, 0, len(cfg.Connections))
	for i := range cfg.Connections {
		cn := &cfg.Connections[i]
		if ConnectionProbeEligible(cfg, cn) {
			ids = append(ids, cn.ID)
		}
	}
	return ids
}

// ConnectionEnabled reports whether connection id exists in cfg and is eligible
// for probing and routing.
func ConnectionEnabled(cfg *model.Config, id string) bool {
	if cfg != nil {
		for i := range cfg.Connections {
			cn := &cfg.Connections[i]
			if cn.ID == id {
				return ConnectionProbeEligible(cfg, cn)
			}
		}
	}
	return false
}

// RestoreSubscriptionMember keeps an allowed backup without evaluating probes
// from a potentially different target. The next probe cycle owns switching.
func RestoreSubscriptionMember(mode string, manualOrder, members []string, defaultMember, cur string) string {
	if mode == model.SubscriptionManual {
		if !slices.Contains(manualOrder, cur) {
			return defaultMember
		}
	} else if !slices.Contains(members, cur) {
		if len(members) == 0 {
			return defaultMember
		}
		return members[0]
	}
	return cur
}

// FormatDuration formats an elapsed health duration for audit messages.
func FormatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	return fmt.Sprintf("%d min %d s", int(d.Minutes()), int(d.Seconds())%60)
}
