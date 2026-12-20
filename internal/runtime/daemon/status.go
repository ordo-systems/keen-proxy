package daemon

import (
	"context"
	"net/netip"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/routertime"
)

// NoTokenFrom returns trusted dashboard networks from the atomic configuration
// snapshot, avoiding locks and configuration copies on every API request.
func (d *Daemon) NoTokenFrom() []netip.Prefix {
	if cfg := d.live.Load(); cfg != nil {
		return cfg.API.NoTokenPrefixes()
	}
	return nil
}

// Config returns a deep copy of the current configuration and its revision.
func (d *Daemon) Config() *model.Config {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil {
		return nil
	}
	clone := d.cfg.Clone()
	clone.Revision = d.cfg.Revision
	return clone
}

// Status summarizes daemon, engine, interception, and connection health for the API.
type Status struct {
	Started time.Time `json:"started"`
	// RouterTimezone is the router's configured IANA identity timezone when
	// known. It preserves historical DST rules for display.
	RouterTimezone string `json:"router_timezone,omitempty"`
	// RouterDST contains normalized recurring POSIX DST rules when available,
	// preserving historical transitions for displays without an IANA name.
	RouterDST *routertime.DST `json:"router_dst,omitempty"`
	// RouterUTCOffsetMinutes is the current router offset east of UTC when
	// numeric metadata is available, including alongside other timezone fields.
	RouterUTCOffsetMinutes *int `json:"router_utc_offset_minutes,omitempty"`
	// RouterOffsetIntervals lists half-open Unix-second periods whose offset
	// differs from RouterUTCOffsetMinutes for unnamed TZif sources.
	RouterOffsetIntervals []routertime.OffsetInterval `json:"router_offset_intervals,omitempty"`

	Mode          string `json:"mode"`
	Sources       int    `json:"sources"`
	Connections   int    `json:"connections"`
	Groups        int    `json:"groups"`
	Entries       int    `json:"entries"`
	Clients       int    `json:"clients"`
	OnlineDevices int    `json:"online_devices"`
	DNS           string `json:"dns"`
	Firewall      bool   `json:"firewall"`
	// OpenWrtScope is active when the scope firewall and both listeners are
	// ready, guarded when only the fenced plan with ordinary rules is healthy,
	// and unavailable for any other configured state. An empty value means the
	// applied configuration does not use openwrt_scope.
	OpenWrtScope string  `json:"openwrt_scope,omitempty"`
	Restored     int     `json:"restored"`
	GeoIP        GeoInfo `json:"geoip"`
	// ConnCountries maps connection IDs to server country codes for flags.
	ConnCountries map[string]string `json:"conn_countries"`
	// Failover reports each chain's logical selection and any selector error.
	Failover map[string]FailoverInfo `json:"failover"`
	// Health maps connection IDs to their latest probe results.
	Health map[string]ConnHealth `json:"health"`
	// Subscriptions maps subscription IDs to feed state and runtime selection.
	Subscriptions map[string]SubscriptionInfo `json:"subscriptions,omitempty"`
	// ConfigRevision identifies the applied snapshot that owns the feed status.
	ConfigRevision string `json:"config_revision,omitempty"`
	// SavePending marks a live configuration whose YAML write failed and is
	// being retried; a restart before it succeeds would restore older state.
	SavePending bool `json:"save_pending,omitempty"`
	// SaveDurabilityUncertain distinguishes an unconfirmed root commit from a failed write before commit.
	SaveDurabilityUncertain bool `json:"save_durability_uncertain,omitempty"`
	// ConfigMigrationPending means startup has not yet committed the split format.
	ConfigMigrationPending bool `json:"config_migration_pending,omitempty"`
	// DirectSources shows explicitly configured addresses even after assignment is lost.
	DirectSources []DirectSourceStatus `json:"direct_sources,omitempty"`
}

type statusFirewallProbe struct {
	fw               *netfilter.Firewall
	plan             netfilter.Plan
	checkNativeRoute bool
	nativeRoute      netfilter.TProxyRoute
	checkRoute       func(netfilter.TProxyRoute) (bool, error)
	scopeWhenHealthy string
}

// Status snapshots runtime health under d.mu and checks active firewall entry
// jumps outside the daemon lock.
func (d *Daemon) Status(ctx context.Context) Status {
	routerTime := d.routerTimeSettings(time.Now())
	st, probe, checkFirewall := d.statusSnapshot(routerTime)
	if !checkFirewall {
		return st
	}
	healthy := probe.fw.Healthy(ctx, probe.plan)
	if healthy && probe.checkNativeRoute {
		if probe.checkRoute == nil {
			healthy = false
		} else {
			ready, err := probe.checkRoute(probe.nativeRoute)
			healthy = err == nil && ready
		}
	}
	st.Firewall = healthy
	if healthy {
		st.OpenWrtScope = probe.scopeWhenHealthy
	}
	return st
}

func (d *Daemon) statusSnapshot(routerTime routertime.Settings) (Status, statusFirewallProbe, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := Status{
		Started: d.started, Restored: d.restored, OnlineDevices: len(d.neighbors.Unique),
		RouterTimezone: routerTime.Timezone, RouterDST: routerTime.DST, RouterUTCOffsetMinutes: routerTime.UTCOffsetMinutes,
		RouterOffsetIntervals: routerTime.OffsetIntervals,
	}
	if d.cfg == nil {
		return st, statusFirewallProbe{}, false
	}
	if len(d.cfg.LAN.AdditionalInterfaces) != 0 {
		for mac := range d.neighbors.Multiple {
			if _, known := d.neighbors.Unique[mac]; !known {
				st.OnlineDevices++
			}
		}
	}
	st.Mode = string(d.cfg.Intercept.Mode)
	st.Sources = d.plan.SourceCount()
	st.Connections = len(d.cfg.Connections)
	st.Groups = len(d.cfg.Groups)
	st.Clients = len(d.cfg.Clients)
	for _, g := range d.cfg.Groups {
		st.Entries += len(g.Entries)
	}
	if d.dns != nil {
		st.DNS = d.dns.Addr()
	}
	// A pending rollback keeps the previous snapshot even if d.cfg was briefly
	// replaced while preparing a rejected draft.
	scopeCfg := d.cfg
	if pending := d.apply.rollbackPendingLocked(); pending != nil {
		scopeCfg = pending
	}
	st.OpenWrtScope = d.openWrtScopeStateLocked(scopeCfg, false)
	st.DirectSources = d.directSourceStatus(scopeCfg)
	st.SavePending = d.apply.unsavedLocked() != nil
	st.SaveDurabilityUncertain = d.apply.saveDurabilityUncertainLocked()
	st.ConfigMigrationPending = d.apply.migrationPendingLocked()
	st.ConfigRevision = d.cfg.Revision
	st.GeoIP = d.geoInfoLocked()
	st.ConnCountries = d.geo.conns
	st.Failover, st.Health = d.failoverInfoLocked()
	st.Subscriptions = d.subscriptionInfoLocked()

	if !d.firewallPlanReadyLocked() || d.opt.Firewall == nil || d.opt.Firewall.Run == nil {
		return st, statusFirewallProbe{}, false
	}
	probe := statusFirewallProbe{
		fw:               d.opt.Firewall,
		plan:             d.plan,
		scopeWhenHealthy: d.openWrtScopeStateLocked(scopeCfg, true),
	}
	if isNativeNFT(d.plan) && d.plan.Mode == model.InterceptTProxy {
		probe.checkNativeRoute = true
		probe.nativeRoute = netfilter.TProxyRoute{Mark: d.cfg.Intercept.FWMark, Table: d.cfg.Intercept.RouteTable}
		probe.checkRoute = d.checkTProxyRoute
	}
	return st, probe, true
}

// Stats returns connection traffic history and summaries.
func (d *Daemon) Stats(withSeries bool) stats.Snapshot { return d.stats.Snapshot(withSeries) }

// Hosts returns per-host traffic for one connection.
func (d *Daemon) Hosts(tag, query string, limit int) ([]stats.Host, int) {
	return d.stats.Hosts(tag, query, limit)
}
