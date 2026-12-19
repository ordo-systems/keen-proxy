package daemon

import (
	"time"

	"github.com/ordo-systems/keen-proxy/internal/platform/routertime"
)

// routerTimeSettings reads the router's live timezone settings for status.
// It runs outside d.mu because it inspects small local files and must not
// extend the configuration lock. A nil resolver on a hand-built daemon omits
// metadata instead of probing the host filesystem.
func (d *Daemon) routerTimeSettings(now time.Time) routertime.Settings {
	if d.routerTime == nil {
		return routertime.Settings{}
	}
	return d.routerTime(now)
}
