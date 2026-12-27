package daemon

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/filterlist"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/ndms"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/routertime"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

// daemonHooks holds injectable platform, persistence, and test callbacks.
//
// Lock ownership: initialized once in New (or by tests before concurrent access)
// and read-only during daemon operation; no lock is required to read these hooks.
type daemonHooks struct {
	tproxyProbe       func(context.Context) kmods.TProxyReadiness
	moduleDiagnostics func(context.Context) kmods.KernelModules
	moduleAutoload    func(context.Context, string) (bool, error)

	readTopology      func(*model.Config) (topology.Topology, error)
	readNDMS          func(context.Context) (ndmsSnapshot, string)
	readNDMSDNS       func(context.Context) ([]ndms.DNSHost, string)
	readDirectSources func() ([]DirectSourceAddress, error)
	// routerTime resolves the configured router timezone for status without
	// holding d.mu, so a timezone change applies without restarting. Nil on
	// hand-built daemons omits timezone metadata.
	routerTime func(time.Time) routertime.Settings

	confirmManagedConfig func(string) (bool, error)
	saveConfig           func(string, *model.Config) error // persistence transaction boundary for fault injection
	acquireTProxyRoute   func(netfilter.TProxyRoute) (func() error, error)
	checkTProxyRoute     func(netfilter.TProxyRoute) (bool, error)
	preflightTProxyRoute func(netfilter.TProxyRoute) error
	reconcileTProxyRoute func(*netfilter.TProxyRouteLease, netfilter.TProxyRoute) error
	// retireLegacyTProxyRoute removes an older release's unscoped rule when
	// there is no ingress to acquire a route for.
	retireLegacyTProxyRoute func(netfilter.TProxyRoute) error
	readLabels              func(context.Context) map[string]string
}

// domainRuntime holds domain-observation caching, background resolution and
// publication scheduling, and FakeIP lookup state.
//
// Lock ownership:
//   - domains, domainSlots, domainWake, and domainUrgent are immutable after New
//     (domains is internally synchronized).
//   - domainGeneration, domainPublished, domainFirstQueued, domainFallback,
//     domainIndex, domainDNSRouteGen, and fakeIP are lock-free atomics
//     (configuration-derived snapshots are written under Daemon.mu, except
//     domainIndex which is lazily cached per immutable *model.Config pointer).
//   - domainMu protects domainError, domainWritten, domainFingerprint,
//     domainPublishedFiles, domainPublishedCfg, domainPublishedLocal,
//     domainCleanedCfg, domainCleanRetryDir, and domainCleanRetryAt.
//     Lock order: Daemon.mu -> domainMu (leaf lock).
//   - domainUrgentMu protects domainUrgentAt.
//     Lock order: Daemon.mu -> domainUrgentMu (leaf lock; never nested with domainMu).
type domainRuntime struct {
	domainGeneration     atomic.Pointer[domainGeneration]
	domains              *domaincache.Cache
	domainSlots          chan struct{}
	domainWake           chan struct{}
	domainUrgent         chan struct{}
	domainUrgentMu       sync.Mutex
	domainUrgentAt       time.Time     // earliest requested write deadline; zero means no deadline
	domainPublished      atomic.Uint64 // cache revision last written to the rule files
	domainMu             sync.Mutex
	domainError          string
	domainWritten        time.Time
	domainFingerprint    []byte
	domainPublishedFiles []string        // dns-*.json filenames written on the last successful publish
	domainPublishedCfg   *model.Config   // config pointer last published to rule files
	domainPublishedLocal *model.LocalDNS // localDNS pointer last published to rule files
	domainCleanedCfg     *model.Config   // config pointer last pruned of stale dns-*.json files
	domainCleanRetryDir  string          // failing DNS rule-set dir currently under cleanup cooldown
	domainCleanRetryAt   time.Time       // earliest retry time for domainCleanRetryDir
	domainFirstQueued    atomic.Bool     // one first-answer wake until the next publication attempt
	domainDNSRouteGen    atomic.Uint64   // monotonic counter incremented on DNS failover outbound switches
	domainFallback       atomic.Pointer[compile.DNSFallbackMatcher]
	domainIndex          atomic.Pointer[domainConfigIndex]
	localDNS             atomic.Pointer[model.LocalDNS]
	fakeIP               atomic.Pointer[fakeIPState]
}

// featureRuntime holds the DNS filter-list manager and DNS audit/fallback status.
//
// Lock ownership:
//   - filters is immutable after New and internally synchronized.
//   - featureMu protects dnsInfo, dnsStatusEpoch, and dnsUDPAttempted.
//     Lock order: Daemon.mu -> featureMu (leaf lock).
type featureRuntime struct {
	filters         *filterlist.Manager
	featureMu       sync.Mutex
	dnsInfo         DNSInfo
	dnsStatusEpoch  uint64 // fences resolver callbacks across listener replacement; protected by featureMu
	dnsUDPAttempted bool   // open plaintext fallback episode; protected by featureMu
}

// applyRuntime holds startup activation gates, configuration revision and
// persistence transaction state, rollback retention, route metadata publication,
// and process memory limits (see apply_state.go).
//
// Lock ownership: all fields are protected by Daemon.mu, except memoryBaseline,
// memoryDefault, and revisionEpoch (immutable after New) and
// activeRouteMetadata (written under Daemon.mu, read lock-free). Callers
// outside apply_state.go access this state through its methods.
type applyRuntime struct {
	// startupTopology is the single snapshot consumed by the first activation.
	startupTopology *topology.Topology
	// Set only around startup activation while mu is held, even if Apply ran first.
	startingInterception bool
	// startupBlocked is protected by mu and closed on first successful activation.
	startupBlocked                chan struct{}
	startupFirewallCleanupPending bool // delay initial readiness until residual state is removed
	startupNativeSRSRecovery      bool // the saved plan needs missing or damaged native SRS bytes
	startupGeoRecovery            bool // the saved plan needs an invalid IP database replaced or disabled

	// Revisions for config snapshots and staged feed updates are unique across
	// the daemon lifetime and must not repeat on restart.
	revisionEpoch string
	revisionSeq   uint64
	// unsaved keeps an applied configuration whose YAML write failed, for
	// persistence retries without another engine restart.
	unsaved *model.Config
	// A managed root is visible, but its directory sync did not confirm durability.
	saveDurabilityUncertain bool
	migrationPending        bool
	// recoveryConfigStale marks a retained blocked-startup configuration that
	// an ambiguous recovery save may have superseded on disk. Only an explicit
	// Apply may re-establish the saved configuration.
	recoveryConfigStale bool
	// rollbackPending keeps the previous configuration until its plan dependencies are ready.
	rollbackPending *model.Config
	rollbackIngress []string // eligibility associated with the retained neighbor snapshot
	// retiredTags lists removed connection IDs whose tracker history and
	// rule-set files are dropped once their last flow closes.
	retiredTags map[string]bool
	// serverHosts maps connection IDs to server hosts from the latest compilation.
	serverHosts map[string]string
	// Route metadata is staged under mu, then activated at core admission.
	stagedRouteMetadata *routeMetadata
	activeRouteMetadata atomic.Pointer[routeMetadata]
	// coreRestarted records whether the latest applyLocked restarted the engine.
	coreRestarted bool
	// memoryBaseline is the process limit captured before configuration is applied.
	memoryBaseline int64
	// memoryDefault honors the startup limit, falling back to 768 MiB when unset.
	memoryDefault int64
	// memoryActive is the limit from the last successful activation.
	memoryActive int64
}

// interceptionRuntime holds DNS interceptor listeners, TPROXY policy-route lease
// ownership, firewall/nftables plan and reconciliation state, and accepted topology.
//
// Lock ownership: all fields are protected by Daemon.mu, except firewallWake
// (immutable channel after New; the watchdog is the sole consumer) and
// dnsAdmission (synchronized internally for DNS admission gating).
type interceptionRuntime struct {
	dns                    *dnsfront.Server
	dnsScoped              *dnsfront.Server
	dnsScopeResolver       *dnsfront.Server
	dnsPolicy              *model.Config // bound listener policy, not the last Apply attempt
	dnsBoundIfIndex        int           // device incarnation of both ordinary FakeIP sockets
	dnsAdmission           dnsfront.Admission
	dnsResumeAfterFirewall bool // rollback restored the previous dependencies, but not its firewall

	route               netfilter.TProxyRoute
	routeLease          *netfilter.TProxyRouteLease // ownership, only consulted while routeRelease is held
	routeRelease        func() error                // non-nil while a TPROXY policy route is acquired
	routeReleasePending bool                        // a failed release may have removed only part of the lease

	plan             netfilter.Plan
	planOn           bool           // entry jumps may be installed (also after a partial install)
	planPending      bool           // installation failed after the plan and its dependencies were prepared
	ingressInstalled bool           // the current plan's firewall installation is known
	installedScope   netfilter.Plan // last committed nft scope, independent of legacy plan rollback
	scopeMayExist    bool           // includes startup orphans and transactions with uncertain completion
	firewallRun      firewallReconciliation
	// dependenciesPending marks rule-set files or engine state that may be
	// partially updated. Jumps stay detached until a full republish succeeds.
	dependenciesPending bool
	// topology is the accepted runtime snapshot used by later recompiles.
	topology          topology.Topology
	scopeBoundIfIndex int // device bound by the scoped TCP inlet, including when guarded
	// ingressNotice deduplicates operator logs about skipped ingress.
	ingressNotice     string
	planDetachPending bool // stale jumps not yet confirmed detached; never repair them
	restored          int  // number of watchdog firewall restorations
	// firewallWake coalesces external checks; the watchdog remains the sole consumer.
	firewallWake chan string
}

// deviceRuntime holds LAN neighbor observations, NDMS policy snapshots, router
// labels, device-name cache, observed client owners, and bound-client quarantine.
//
// Lock ownership: all fields are protected by Daemon.mu, except journalClients
// (lock-free atomic snapshot updated under Daemon.mu).
type deviceRuntime struct {
	neighbors             devices.Neighbors
	neighborUpdatePending bool // a rejected neighbor compile requires a fresh ARP read
	deviceNames           map[string]cachedDeviceName
	routerLabels          map[string]string
	labelsUntil           time.Time
	journalClients        atomic.Pointer[clientSnapshot]
	observedOwners        map[netip.Addr]string
	observedUntil         time.Time
	ndms                  ndmsState
	ndmsDNS               ndmsDNSState
	ndmsDNSPreview        *ndmsDNSPreviewCall
	// Quarantine survives firewall reloads and core swaps until a fresh plan commits.
	boundClientFencePending bool
	boundClientNDMS         ndmsSnapshot // last usable NDMS observation during quarantine
}

// geoRuntime holds GeoIP database update state, the GeoSite catalog cache, and
// native SRS staging/validation state.
//
// Lock ownership:
//   - nativeSRSWork serializes GeoSite catalog downloads/indexing and native SRS
//     staging/refresh work separately from Apply, protecting geoSite,
//     geoSiteSequence, and geoSiteLastApplied.
//     Lock order: nativeSRSWork -> Daemon.mu (never acquire nativeSRSWork while holding Daemon.mu).
//   - nativeSRSState, nativeSRSRuleCounts, geo, and geoUpdate are protected by Daemon.mu.
//   - nativeSRSDir, geoStore, and geoWake are immutable after New.
type geoRuntime struct {
	// Serialize native SRS downloads/validation separately from Apply.
	nativeSRSWork       sync.Mutex
	geoSite             geoSiteDownload            // serialized by nativeSRSWork
	geoSiteSequence     uint64                     // increases on successful DAT indexing; protected by nativeSRSWork
	geoSiteLastApplied  geoSiteSnapshot            // keeps newer evidence after eviction; protected by nativeSRSWork
	nativeSRSState      map[string]NativeSRSStatus // protected by Daemon.mu
	nativeSRSDir        string                     // stable for the configuration's lifetime, even during persistence retries
	nativeSRSRuleCounts map[string]int             // validated rule counts keyed by digest; protected by Daemon.mu

	geo geoState // protected by Daemon.mu
	// geoStore owns downloaded IP databases; geoWake triggers a check.
	geoStore  *geoip.Store
	geoWake   chan struct{}
	geoUpdate *geoUpdate // active attempt and cancellation; protected by Daemon.mu
}

// failoverRuntime holds fallback chains, selected members, probe health state,
// and DNS recovery state (see failover.go and failover_state.go).
//
// Lock ownership: all fields are protected by Daemon.mu; callers outside
// failover_state.go access this state through its *Locked methods.
type failoverRuntime struct {
	chains                []compile.FailoverChain
	active                map[string]string
	failoverErrors        map[string]error // failed rollbacks awaiting selector reconciliation
	health                map[string]*health
	allDown               map[string]bool
	probeAddr             probeAddress // last protected answer for the current host and policy
	probeTargetGeneration uint64       // advances on a committed probe URL or DNS trust change
	dnsRecovery           dnsRecovery
}

// subscriptionRuntime holds subscription selector chains, feed refresh state
// (see subscriptions.go and subscription_state.go), and the lazy-loaded
// installation HWID secret.
//
// Lock ownership:
//   - subChains and subs are protected by Daemon.mu; subWake is immutable after New.
//   - installationSecretMu protects installationSecret. It is an independent leaf
//     lock and is never nested with Daemon.mu or any other daemon lock.
//   - Callers outside subscription_state.go access this state through its methods.
type subscriptionRuntime struct {
	subChains []compile.SubscriptionChain
	subs      map[string]*subState
	subWake   chan struct{}

	// Loaded once from private persistent storage on the first opted-in fetch.
	installationSecretMu sync.Mutex
	installationSecret   string
}
