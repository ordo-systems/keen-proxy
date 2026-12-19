package daemon

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// publishAppliedConfigLocked advances the live revision and releases dependent
// work only once the runtime is accepted, even when a live save must be retried.
func (d *Daemon) publishAppliedConfigLocked(prev, cfg *model.Config, activation chan struct{}, saveErr error) {
	d.journals.SetLogLevel(cfg.System.LogLevel)
	d.unsaved = nil
	if saveErr != nil {
		d.unsaved = cfg
	}
	d.invalidateAppliedProbeEvidenceLocked(prev, cfg)
	cfg.Revision = d.nextRevisionLocked()
	d.syncSubscriptionSourcesLocked(prev, cfg)
	d.syncNativeSRSLocked(cfg)
	d.trackRemovedConnectionsLocked(prev, cfg)
	d.live.Store(cfg)
	d.publishClientsLocked(time.Now())
	if !d.fakeIPWithoutIngress() {
		d.dnsAdmission.Resume()
	}
	d.recoveryConfigStale = false // The saved root and the retained configuration agree again.
	if activation != nil {
		d.startupBlocked = nil
		d.startupNativeSRSRecovery = false
		d.startupGeoRecovery = false
		d.geo.activationFailures = 0
		d.geo.activationNext = time.Time{}
		close(activation)
	}
	geoChanged := geoDownloadChanged(prev, cfg)
	if geoChanged {
		d.cancelGeoUpdateLocked(errGeoSuperseded)
	}
	if geoChanged || !slices.Equal(prev.GeoIP.Databases, cfg.GeoIP.Databases) {
		// Check the new download policy and newly enabled databases promptly.
		d.wakeGeo()
	}
	d.wakeSubs()
	go d.refreshConnCountries(context.Background())
}

func (d *Daemon) invalidateAppliedProbeEvidenceLocked(prev, cfg *model.Config) {
	// Evidence belongs to the committed policy, not a draft that may roll back.
	if prev == nil {
		return
	}
	targetChanged := prev.Failover.URL != cfg.Failover.URL
	if targetChanged || probeDNSPolicyChanged(prev, cfg) {
		d.probeTargetGeneration++
		d.probeAddr = probeAddress{}
		d.dnsRecovery = dnsRecovery{}
	}
	if targetChanged {
		clear(d.health)
		clear(d.allDown)
	}
}

// probeDNSPolicyChanged tests resolver and route authority, not listener-only
// settings that can restart DNS without changing who supplies probe answers.
func probeDNSPolicyChanged(prev, next *model.Config) bool {
	a, b := prev.DNS, next.DNS
	if a.Route != b.Route || a.Connection != b.Connection || a.Failure != b.Failure ||
		!slices.Equal(a.Upstreams, b.Upstreams) || !maps.Equal(a.Bootstrap, b.Bootstrap) {
		return true
	}
	return b.Route == "connection" && (!dnsRouteMatches(prev, next) ||
		lanIngressChanged(prev.LAN, next.LAN) || !slices.Equal(prev.LAN.WANInterfaces(), next.LAN.WANInterfaces()))
}
