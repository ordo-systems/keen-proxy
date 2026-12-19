package daemon

import (
	"context"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/filterlist"
)

// FilterStatus reports the state of each configured DNS filter snapshot.
func (d *Daemon) FilterStatus() []filterlist.State { return d.filters.Status() }

// RefreshFilters manually refreshes enabled lists without requiring automatic updates.
func (d *Daemon) RefreshFilters(ctx context.Context) error { return d.filters.Refresh(ctx, false) }

// runFilterUpdates checks for due filter refreshes hourly until cancellation.
func (d *Daemon) runFilterUpdates(ctx context.Context) {
	for {
		if err := d.filters.Refresh(ctx, true); err != nil {
			d.log.Warn("filter update", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}
