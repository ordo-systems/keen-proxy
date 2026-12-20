package daemon

import (
	"context"
	"time"
)

// NotifyFirewallChange schedules a check from the Keenetic NDM hook.
func (d *Daemon) NotifyFirewallChange() {
	d.notifyFirewallChange("netfilter_hook")
}

// NotifyFW4Change schedules a check from the native OpenWrt watcher.
func (d *Daemon) NotifyFW4Change() {
	d.notifyFirewallChange("fw4_event")
}

// Repeated events coalesce; a change during a repair leaves one pending check.
func (d *Daemon) notifyFirewallChange(trigger string) {
	select {
	case d.firewallWake <- trigger:
	default:
	}
}

// runWatchdog serializes event recovery and periodic neighbor/firewall checks.
// The ticker is retained even when no platform event source is available.
func (d *Daemon) runWatchdog(ctx context.Context) {
	tick := time.NewTicker(d.opt.WatchInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			d.watch(ctx)
		case trigger := <-d.firewallWake:
			d.checkFirewallEvent(ctx, trigger)
		}
	}
}

func (d *Daemon) checkFirewallEvent(ctx context.Context, trigger string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	defer func() { d.publishClientsLocked(time.Now()) }()
	if d.apply.isStartupBlockedLocked() {
		_ = d.retryInactiveFirewallCleanupLocked(ctx)
		return
	}
	if _, ok := d.refreshTopologyLocked(ctx); !ok {
		return
	}
	d.checkFirewall(ctx, trigger)
}
