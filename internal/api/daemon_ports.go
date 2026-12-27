package api

import (
	"context"
	"net/http"
	"net/netip"
	"os"

	"github.com/ordo-systems/keen-proxy/internal/domain/filterlist"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
)

// Daemon defines the core daemon capabilities used by the API and its test doubles.
type Daemon interface {
	Domains() daemon.DomainStatus
	RefreshDomains(context.Context, []string, bool) (daemon.DomainStatus, error)
	Config() *model.Config
	Apply(ctx context.Context, cfg *model.Config) error
	// FetchSubscription downloads a feed under the preview's User-Agent and destination policy.
	FetchSubscription(context.Context, string, bool, string, subscription.DestinationPolicy) ([]byte, *subscription.Userinfo, error)
	// RefreshSubscription downloads one feed now; a changed list waits for an
	// idle window unless applied through the revision-checked override.
	RefreshSubscription(ctx context.Context, id string) error
	// ApplyPendingSubscription applies the staged server list immediately
	// without re-downloading the feed, only for the displayed config and list.
	ApplyPendingSubscription(ctx context.Context, id, configRevision, pendingRevision string) error
	Status(ctx context.Context) daemon.Status
	FirewallStatus(ctx context.Context) daemon.FirewallStatus
	DirectSources() ([]daemon.DirectSourceAddress, error)
	Devices() []daemon.Device
	NDMSPolicy() daemon.NDMSPolicyStatus
	NDMSLocalDNS(context.Context) daemon.NDMSDNSStatus
	Stats(withSeries bool) stats.Snapshot
	Hosts(tag, query string, limit int) ([]stats.Host, int)
	Journal(kind journal.Kind) *journal.Journal
	// Mask redacts configuration secrets from exported journal text.
	Mask() func(string) string
	// NoTokenFrom lists networks permitted to access the panel without a token.
	NoTokenFrom() []netip.Prefix
}

// --- Geo, GeoSite, and Native SRS ---

// geoDaemon manages country databases of the applied configuration.
type geoDaemon interface {
	GeoDatabases() []daemon.GeoDatabaseInfo
	UpdateGeo(ctx context.Context, id string) error
	LookupGeo(ip netip.Addr, id string) (daemon.GeoLookup, error)
}

// nativeSRSDaemon manages optional native rule-set storage and remote fetches.
// Offline demo daemons do not implement it because they have no filesystem or remote fetch.
type nativeSRSDaemon interface {
	StageNativeSRS(context.Context, []byte) (string, error)
	FetchNativeSRS(context.Context, string) (string, error)
	NativeSRSStatuses() []daemon.NativeSRSStatus
	RefreshNativeSRS(context.Context, string) error
	OpenNativeSRS(string) (*os.File, error)
}

// geoSiteDaemon previews an external GeoSite catalog and stages selected categories.
type geoSiteDaemon interface {
	PreviewGeoSite(context.Context, string) ([]string, error)
	StageGeoSite(context.Context, string, []string) (string, error)
}

func (s *Server) geoPort(w http.ResponseWriter) (geoDaemon, bool) {
	d, ok := s.D.(geoDaemon)
	if !ok {
		writeError(w, http.StatusNotImplemented, "IP databases are unavailable")
	}
	return d, ok
}

func (s *Server) nativeSRSPort() (nativeSRSDaemon, bool) {
	d, ok := s.D.(nativeSRSDaemon)
	return d, ok
}

func geoSitePort(d nativeSRSDaemon) (geoSiteDaemon, bool) {
	source, ok := d.(geoSiteDaemon)
	return source, ok
}

// --- Diagnostics ---

// diagnosticDaemon adds optional connectivity probes without changing failover health.
type diagnosticDaemon interface {
	DiagnosticChecks(context.Context, string) (daemon.DiagnosticReport, error)
}

func (s *Server) diagnosticPort(w http.ResponseWriter) (diagnosticDaemon, bool) {
	d, ok := s.D.(diagnosticDaemon)
	if !ok {
		writeError(w, http.StatusNotImplemented, "diagnostic checks unavailable")
	}
	return d, ok
}

// --- Kernel Modules and TProxy ---

// kernelModuleDaemon inspects and controls optional router firmware kernel modules.
type kernelModuleDaemon interface {
	KernelModuleDiagnostics(context.Context) kmods.KernelModules
	LoadKernelModule(context.Context, string) error
	SetKernelModuleAutoload(context.Context, string, bool) error
}

// tproxyDiagnosticDaemon reports kernel and firewall readiness for TPROXY interception.
type tproxyDiagnosticDaemon interface {
	TProxyReadiness(context.Context) daemon.TProxyDiagnostic
}

// tproxyRecoveryDaemon retries a saved TPROXY startup after prerequisites become ready.
type tproxyRecoveryDaemon interface {
	RetrySavedTProxy(context.Context) error
}

func (s *Server) kernelModulePort() (kernelModuleDaemon, bool) {
	d, ok := s.D.(kernelModuleDaemon)
	return d, ok
}

func (s *Server) tproxyDiagnosticPort() (tproxyDiagnosticDaemon, bool) {
	d, ok := s.D.(tproxyDiagnosticDaemon)
	return d, ok
}

func (s *Server) tproxyRecoveryPort() (tproxyRecoveryDaemon, bool) {
	d, ok := s.D.(tproxyRecoveryDaemon)
	return d, ok
}

// --- Features, DNS, and Filters ---

// dnsCheckDaemon runs an optional connectivity probe for an unsaved DNS policy.
type dnsCheckDaemon interface {
	CheckDNS(context.Context, *model.Config) (daemon.DNSCheck, error)
}

// featureDaemon exposes optional DNS probes and runtime blocklist management.
type featureDaemon interface {
	DNSInfo() daemon.DNSInfo
	FilterStatus() []filterlist.State
	RefreshFilters(context.Context) error
	dnsCheckDaemon
}

// scopeFeatureDaemon exposes a bounded, read-only OpenWrt capability probe.
// Older daemons and the demo do not implement it, so the field stays absent.
type scopeFeatureDaemon interface {
	OpenWrtScopeCapability(context.Context) (available, retryable bool)
}

func (s *Server) featurePort() (featureDaemon, bool) {
	d, ok := s.D.(featureDaemon)
	return d, ok
}

func (s *Server) scopeFeaturePort() (scopeFeatureDaemon, bool) {
	d, ok := s.D.(scopeFeatureDaemon)
	return d, ok
}

func (s *Server) dnsCheckPort() (dnsCheckDaemon, bool) {
	d, ok := s.D.(dnsCheckDaemon)
	return d, ok
}

// --- Demo and Synthetic Updates ---

// demoMode identifies synthetic offline daemons without depending on internal/demo.
type demoMode interface {
	IsDemo() bool
}

// demoUpdater provides synthetic update state and build identity for offline demo daemons.
type demoUpdater interface {
	DemoBuildIdentity(releaseVersion string) (version, variant, arch, revision string, dirty bool)
	DemoUpdateStatus(releaseVersion string) update.Status
	DemoUpdateCheck(releaseVersion string) update.Status
	DemoUpdateSave(releaseVersion string, prefs update.Preferences) error
	DemoUpdateInstall(releaseVersion, target string, rollback bool, migrate *bool) error
	DemoUpdateLog(releaseVersion string) update.InstallerLog
}

func (s *Server) isDemo() bool {
	m, ok := s.D.(demoMode)
	return ok && m.IsDemo()
}

// demoUpdaterPort returns the synthetic update backend when no real update manager is attached.
func (s *Server) demoUpdaterPort() (demoUpdater, bool) {
	if s.Updates != nil {
		return nil, false
	}
	u, ok := s.D.(demoUpdater)
	return u, ok
}

// --- Ingress and Configuration History ---

// appliedIngressDaemon reports the saved LAN membership and installed ingress snapshot
// from the same daemon generation.
type appliedIngressDaemon interface {
	AppliedIngress() (model.LAN, topology.IngressSelection, bool, string)
}

// previousConfigDaemon exposes the optional stored prior configuration for draft recovery.
type previousConfigDaemon interface {
	PreviousConfig() (*model.Config, error)
}

func (s *Server) appliedIngressPort() (appliedIngressDaemon, bool) {
	d, ok := s.D.(appliedIngressDaemon)
	return d, ok
}

func (s *Server) previousConfigPort() (previousConfigDaemon, bool) {
	d, ok := s.D.(previousConfigDaemon)
	return d, ok
}
