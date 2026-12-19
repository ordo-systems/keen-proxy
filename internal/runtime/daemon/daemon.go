// Package daemon coordinates configuration, compilation, sing-box, DNS, and
// firewall lifecycle. Its watchdog restores runtime state, while Apply updates
// configuration and restarts only components whose inputs changed.
package daemon

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/catalog"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/domain/filterlist"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/lists"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/routertime"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
)

var errPolicyRouteAcquisition = errors.New("acquire TPROXY policy route")
var errProtectionPreflight = errors.New("prepare runtime topology snapshot")

// logLineBreaks collapses line breaks so one log attribute cannot forge
// another record. The replacer is also a recognized sanitizer for log injection.
var logLineBreaks = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\u2028", " ", "\u2029", " ")

// logLine returns a diagnostic value that stays on one line when logged.
func logLine(s string) string { return logLineBreaks.Replace(s) }

// Options supplies local paths, runtime dependencies, and watchdog settings.
type Options struct {
	ConfigPath    string
	InitialConfig *model.Config // optional validated startup snapshot; ownership transfers to the daemon
	ARPPath       string        // /proc/net/arp
	RuleSetDir    string        // local sing-box client address rule-sets
	WatchInterval time.Duration // watchdog interval for firewall and neighbor checks
	Firewall      *netfilter.Firewall
	Log           *slog.Logger
	Journals      journal.Set                                                          // nil creates in-memory journals
	SingBoxLog    string                                                               // sing-box log destination (see engine.LogOutput)
	NativeOpenWrt bool                                                                 // native controller permits probing for an orphaned nft scope on startup
	DeviceNames   func(context.Context, map[string]netip.Addr) map[string]devices.Name // optional local name source
	// OnStartupBlocked runs under the daemon lock once management-only startup
	// is initialized and residual interception rules are confirmed removed.
	// It must return promptly without calling daemon methods.
	OnStartupBlocked func()
	// OnStartupActive runs under the daemon lock after the initial apply in Run,
	// not after a later Apply or recovery. It must return promptly without calling daemon methods.
	OnStartupActive func()
}

// Daemon owns runtime components and coordinates serialized configuration changes.
type Daemon struct {
	domainGeneration  atomic.Pointer[domainGeneration]
	filters           *filterlist.Manager
	featureMu         sync.Mutex
	dnsInfo           DNSInfo
	dnsStatusEpoch    uint64 // fences resolver callbacks across listener replacement; protected by featureMu
	dnsUDPAttempted   bool   // open plaintext fallback episode, protected by featureMu
	domains           *domaincache.Cache
	domainSlots       chan struct{}
	domainWake        chan struct{}
	domainUrgent      chan struct{}
	domainUrgentMu    sync.Mutex
	domainUrgentAt    time.Time     // earliest requested write deadline; zero means no deadline
	domainPublished   atomic.Uint64 // cache revision last written to the rule files
	domainMu          sync.Mutex
	domainError       string
	domainWritten     time.Time
	domainFingerprint []byte
	domainFirstQueued atomic.Bool // one first-answer wake until the next publication attempt
	domainFallback    atomic.Pointer[compile.DNSFallbackMatcher]
	fakeIP            atomic.Pointer[fakeIPState]
	opt               Options
	log               *slog.Logger
	tproxyProbe       func(context.Context) netfilter.TProxyReadiness
	moduleDiagnostics func(context.Context) netfilter.KernelModules
	moduleAutoload    func(context.Context, string) (bool, error)

	readTopology      func(*model.Config) (netfilter.Topology, error)
	readNDMS          func(context.Context) (ndmsSnapshot, string)
	readDirectSources func() ([]DirectSourceAddress, error)
	// routerTime resolves the configured router timezone for status without
	// holding d.mu, so a timezone change applies without restarting. Nil on
	// hand-built daemons omits timezone metadata.
	routerTime func(time.Time) routertime.Settings
	// startupTopology is the single snapshot consumed by the first activation.
	startupTopology *netfilter.Topology
	// Set only around startup activation while mu is held, even if Apply ran first.
	startingInterception bool

	// startupBlocked is protected by mu and closed on first successful activation.
	startupBlocked                chan struct{}
	startupFirewallCleanupPending bool // delay initial readiness until residual state is removed
	startupNativeSRSRecovery      bool // the saved plan needs missing or damaged native SRS bytes
	startupGeoRecovery            bool // the saved plan needs an invalid IP database replaced or disabled

	mu     sync.Mutex // serializes apply and protects runtime state below, except atomic live
	runCtx context.Context
	closed bool
	cfg    *model.Config
	// Serialize native SRS downloads/validation separately from Apply.
	nativeSRSWork       sync.Mutex
	geoSite             geoSiteDownload            // Access serialized by nativeSRSWork.
	geoSiteSequence     uint64                     // Increases on successful DAT indexing; protected by nativeSRSWork.
	geoSiteLastApplied  geoSiteSnapshot            // Keeps newer evidence after eviction; protected by nativeSRSWork.
	nativeSRSState      map[string]NativeSRSStatus // protected by mu
	nativeSRSDir        string                     // stable for the configuration's lifetime, even during persistence retries
	nativeSRSRuleCounts map[string]int             // validated rule counts keyed by digest, protected by mu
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
	confirmManagedConfig    func(string) (bool, error)
	saveConfig              func(string, *model.Config) error // persistence transaction boundary for fault injection
	// recoveryConfigStale marks a retained blocked-startup configuration that
	// an ambiguous recovery save may have superseded on disk. Only an explicit
	// Apply may re-establish the saved configuration.
	recoveryConfigStale bool
	// retiredTags lists removed connection IDs whose tracker history and
	// rule-set files are dropped once their last flow closes.
	retiredTags            map[string]bool
	eng                    engine.Engine
	dns                    *dnsfront.Server
	dnsScoped              *dnsfront.Server
	dnsScopeResolver       *dnsfront.Server
	dnsPolicy              *model.Config // bound listener policy, not the last Apply attempt
	dnsBoundIfIndex        int           // device incarnation of both ordinary FakeIP sockets
	dnsAdmission           dnsfront.Admission
	dnsResumeAfterFirewall bool // rollback restored the previous dependencies, but not its firewall
	route                  netfilter.TProxyRoute
	routeLease             *netfilter.TProxyRouteLease // ownership, only consulted while routeRelease is held
	routeRelease           func() error                // non-nil while a TPROXY policy route is acquired
	routeReleasePending    bool                        // a failed release may have removed only part of the lease
	acquireTProxyRoute     func(netfilter.TProxyRoute) (func() error, error)
	checkTProxyRoute       func(netfilter.TProxyRoute) (bool, error)
	preflightTProxyRoute   func(netfilter.TProxyRoute) error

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
	// Quarantine survives firewall reloads and core swaps until a fresh plan commits.
	boundClientFencePending bool
	boundClientNDMS         ndmsSnapshot // last usable NDMS observation during quarantine
	// topology is the accepted runtime snapshot used by later recompiles.
	topology          netfilter.Topology
	scopeBoundIfIndex int // device bound by the scoped TCP inlet, including when guarded
	// ingressNotice deduplicates operator logs about skipped ingress.
	ingressNotice string

	planDetachPending bool // stale jumps not yet confirmed detached; never repair them

	neighbors      devices.Neighbors
	deviceNames    map[string]cachedDeviceName
	readLabels     func(context.Context) map[string]string
	routerLabels   map[string]string
	labelsUntil    time.Time
	journalClients atomic.Pointer[clientSnapshot]
	observedOwners map[netip.Addr]string
	observedUntil  time.Time
	ndms           ndmsState
	started        time.Time
	restored       int // number of watchdog firewall restorations
	stats          *stats.Tracker
	geo            geoState

	neighborUpdatePending bool // a rejected neighbor compile requires a fresh ARP read

	// rollbackPending keeps the previous configuration until its plan dependencies are ready.
	rollbackPending *model.Config
	rollbackIngress []string // eligibility associated with the retained neighbor snapshot

	// geoStore owns downloaded IP databases; geoWake triggers a check.
	geoStore  *geoip.Store
	geoWake   chan struct{}
	geoUpdate *geoUpdate // active attempt and cancellation, protected by mu
	// firewallWake coalesces external checks; the watchdog remains the sole consumer.
	firewallWake chan string
	// serverHosts maps connection IDs to server hosts from the latest compilation.
	serverHosts map[string]string
	journals    journal.Set
	// live publishes the accepted configuration for lock-free runtime reads.
	live atomic.Pointer[model.Config]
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
	// Fallback chains, selected members, and probe results from the latest
	// compilation (see failover.go).
	chains                []compile.FailoverChain
	active                map[string]string
	failoverErrors        map[string]error // failed rollbacks awaiting selector reconciliation
	health                map[string]*health
	allDown               map[string]bool
	probeAddr             probeAddress // last protected answer for the current host and policy
	probeTargetGeneration uint64       // advances on a committed probe URL or DNS trust change
	dnsRecovery           dnsRecovery
	// Subscription selectors and feed state (see subscriptions.go).
	subChains []compile.SubscriptionChain
	subs      map[string]*subState
	subWake   chan struct{}

	// Loaded once from private persistent storage on the first opted-in fetch.
	installationSecretMu sync.Mutex
	installationSecret   string
}

// New creates a daemon with default paths and in-memory journals when omitted.
// It captures the current process memory limit and does not start listeners
// or install interception rules.
func New(opt Options) *Daemon {
	baseline := debug.SetMemoryLimit(-1)
	memoryDefault := baseline
	if baseline == math.MaxInt64 && os.Getenv("GOMEMLIMIT") == "" {
		memoryDefault = 768 * 1024 * 1024
	}
	opt = defaultDaemonOptions(opt)
	nativeSRSDir := model.NativeRuleSetDir(opt.ConfigPath)
	if opt.ConfigPath == "" {
		nativeSRSDir = filepath.Join(opt.RuleSetDir, "native")
	}
	d := &Daemon{
		domains: domaincache.New(time.Now), domainSlots: make(chan struct{}, 4), domainWake: make(chan struct{}, 1), domainUrgent: make(chan struct{}, 1), opt: opt, log: opt.Log, stats: stats.NewTracker(), journals: opt.Journals,
		active: map[string]string{}, health: map[string]*health{}, allDown: map[string]bool{},
		subs: map[string]*subState{}, subWake: make(chan struct{}, 1),
		revisionEpoch: rand.Text(),
		nativeSRSDir:  nativeSRSDir,
	}
	d.confirmManagedConfig = configstore.ConfirmManaged
	d.saveConfig = configstore.Save
	d.acquireTProxyRoute = d.acquireRouteLease
	d.checkTProxyRoute = netfilter.TProxyRoute.Ready
	d.preflightTProxyRoute = d.inspectCandidateRoute
	d.tproxyProbe = opt.Firewall.TProxyReadiness
	d.moduleDiagnostics = opt.Firewall.KernelModuleDiagnostics
	d.moduleAutoload = opt.Firewall.AutoloadKernelModule
	d.readTopology = netfilter.ReadConfigTopology
	d.readNDMS = newNDMSReader()
	labelClient := newNDMSClient()
	d.readLabels = func(ctx context.Context) map[string]string {
		if !ndmsPlatformReady() {
			return nil
		}
		return readRouterLabels(ctx, labelClient, ndmsURL)
	}
	d.readDirectSources = DirectSourceAddresses
	routerSources := routertime.DefaultSources()
	d.routerTime = func(now time.Time) routertime.Settings { return routertime.Resolve(routerSources, now) }
	d.memoryBaseline = baseline
	d.memoryDefault = memoryDefault
	d.memoryActive = baseline
	d.filters = filterlist.New(filepath.Join(filepath.Dir(opt.RuleSetDir), "filters"), nil)
	d.geoStore = geoip.NewStore(filepath.Join(filepath.Dir(opt.RuleSetDir), "geoip"))
	d.geoWake = make(chan struct{}, 1)
	d.firewallWake = make(chan string, 1)
	d.resetDomainGeneration()
	d.stats.OnRoute = d.onRoute
	d.eng.Tracker = d.stats
	d.eng.LogOutput = opt.SingBoxLog
	if system := d.journals[journal.System]; system != nil {
		d.eng.OnConnectionError = system.AddConnectionError
	}
	d.eng.FakeIPRuntime = engine.FakeIPRuntime{Path: fakeIPDatabasePath(opt), Resolve: d.resolveFakeIP}
	return d
}

// defaultDaemonOptions fills only values the caller omitted.
func defaultDaemonOptions(opt Options) Options {
	if opt.DeviceNames == nil {
		native := opt.NativeOpenWrt
		opt.DeviceNames = devices.NewNameLookup(func() bool { return !native && ndmsPlatformReady() })
	}
	if opt.WatchInterval == 0 {
		opt.WatchInterval = 30 * time.Second
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.RuleSetDir == "" {
		opt.RuleSetDir = "/opt/var/lib/keenproxy/rule-sets"
	}
	if opt.Journals == nil {
		opt.Journals = journal.NewSet("")
	}
	return opt
}

// Run serves until ctx is canceled and reports startup or interception cleanup
// failures. Interception starts last and stops first to protect client DNS.
func (d *Daemon) Run(ctx context.Context) (runErr error) {
	snapshot, reason := d.pollNDMS(ctx)
	d.mu.Lock()
	if d.runCtx != nil || d.closed {
		d.mu.Unlock()
		const reason = "daemon cannot run more than once"
		d.log.Error("keenProxy stopped with an error", "reason", reason)
		return errors.New(reason)
	}
	d.runCtx = ctx
	d.ndms.observe(snapshot, reason)
	defer func() {
		if err := d.shutdownRuntime(); err != nil {
			const reason = "interception cleanup failed"
			d.log.Error("keenProxy stopped with an error", "reason", reason)
			d.audit("system", "Stop keenProxy", "core", "error", reason)
			runErr = errors.Join(runErr, err)
		} else if runErr == nil {
			d.audit("system", "Stop keenProxy", "core", "info", "interception cleanup completed")
		}
	}()
	activated, err := func() (<-chan struct{}, error) {
		defer d.mu.Unlock()
		activated, err := d.startLocked(ctx, d.applyLocked)
		if err != nil {
			d.closed = true
		}
		return activated, err
	}()
	if err != nil {
		reason := configFailureReason(err)
		d.log.Error("keenProxy stopped with an error", "reason", logLine(reason))
		d.audit("system", "Start keenProxy", "core", "error", reason)
		return err
	}
	go d.stats.Run(ctx)
	go d.runConfigMigration(ctx, activated)
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		d.runWatchdog(ctx)
	}()
	runGeoDuringBlocked := false
	if activated != nil {
		d.mu.Lock()
		runGeoDuringBlocked = d.startupGeoRecovery || len(d.geo.invalid) > 0
		d.mu.Unlock()
		if runGeoDuringBlocked {
			go d.runGeoUpdates(ctx)
		}
		// The API can activate interception by applying a configuration while Run waits.
		select {
		case <-activated:
		case <-ctx.Done():
		}
	}
	if ctx.Err() == nil {
		if !runGeoDuringBlocked {
			go d.runGeoUpdates(ctx)
		}
		go d.runFailover(ctx)
		go d.runSubscriptions(ctx)
		go d.runDomains(ctx)
		go d.runFilterUpdates(ctx)
		go d.runNativeSRSUpdates(ctx)
		go d.runDeviceNames(ctx)
	}
	<-watchDone
	d.log.Info("stopping keenProxy")
	return nil
}

// startupTiming records phase boundaries even when startup never reaches readiness.
// Its zero value leaves routine Apply calls uninstrumented.
type startupTiming struct{ log *slog.Logger }

func (s startupTiming) begin(phase string) time.Time {
	if s.log == nil {
		return time.Time{}
	}
	s.log.Info("startup phase started", "phase", phase)
	return time.Now()
}

func (s startupTiming) end(phase string, started time.Time, ok bool) {
	if s.log != nil {
		s.log.Info("startup phase finished", "phase", phase, "elapsed_ms", time.Since(started).Milliseconds(), "ok", ok)
	}
}

// startLocked prepares the saved configuration, then either activates it or
// leaves management available after cleaning up blocked interception.
func (d *Daemon) startLocked(ctx context.Context, activate func(context.Context, *model.Config) error) (<-chan struct{}, error) {
	if ctx.Err() != nil {
		return nil, nil
	}
	started := time.Now()
	timing := startupTiming{log: d.log}
	cfg, nativeNFT, err := d.loadStartupConfigLocked(timing, started)
	if err != nil {
		return nil, err
	}
	d.started = time.Now()
	phase := timing.begin("interception preflight")
	tproxyEnrolled, blocked := d.preflightStartupLocked(ctx, cfg, nativeNFT)
	timing.end("interception preflight", phase, blocked == nil)
	if ctx.Err() != nil {
		return nil, nil
	}
	// Apply the saved recommendation before geo databases and the embedded core start.
	if blocked == nil {
		if err := d.stageMemoryLimit(cfg); err != nil {
			return nil, err
		}
	}
	blocked = d.prepareStartupAssetsLocked(cfg, timing, blocked)
	blocked, err = d.tryStartupActivationLocked(ctx, cfg, nativeNFT, tproxyEnrolled, blocked, activate)
	if err != nil {
		return nil, err
	}
	if blocked != nil {
		return d.startManagementOnlyLocked(ctx, cfg, nativeNFT, started, blocked)
	}
	d.publishActiveStartupLocked(ctx, cfg, started)
	return nil, nil
}

// loadStartupConfigLocked consumes the optional handoff from the command and
// checks configuration durability and sets journal policy before publication.
func (d *Daemon) loadStartupConfigLocked(timing startupTiming, started time.Time) (cfg *model.Config, nativeNFT bool, err error) {
	cfg = d.opt.InitialConfig
	d.opt.InitialConfig = nil
	if cfg == nil {
		cfg, err = configstore.Load(d.opt.ConfigPath)
	}
	// Delay the first write until the file policy is known, but count load time.
	if err == nil {
		d.journals.SetLogLevel(cfg.System.LogLevel)
	}
	timing.begin("configuration")
	defer func() { timing.end("configuration", started, err == nil) }()
	if err != nil {
		return nil, false, atConfigStage(err, "load configuration: "+configstore.DiagnosticReason(err))
	}
	d.confirmConfigStorageLocked()
	catalog.AutoUpdate(cfg)
	nativeNFT = cfg.Firewall.EffectiveBackend() == model.FirewallBackendNFTables
	if cfg.OpenWrtScope != nil || nativeNFT {
		if err := cfg.Validate(); err != nil {
			return nil, false, atConfigStage(err, "validate configuration")
		}
	}
	cfg.Revision = d.nextRevisionLocked()
	return cfg, nativeNFT, nil
}

// preflightStartupLocked checks platform requirements in diagnostic priority order.
func (d *Daemon) preflightStartupLocked(ctx context.Context, cfg *model.Config, nativeNFT bool) (bool, error) {
	if !nativeNFT {
		switch {
		case d.opt.NativeOpenWrt:
			// Keep legacy scoped cleanup independent of a one-off probe. The
			// native interception backend never takes ownership of that table.
			d.scopeMayExist = true
		case cfg.OpenWrtScope != nil:
			d.scopeMayExist = d.opt.Firewall.HasOpenWrtScope(ctx)
		}
	}
	if err := d.openWrtScopePreflight(ctx, cfg); err != nil {
		return false, err
	}
	if err := atConfigStage(validateSavedDNSRouterVPN(cfg), "validate saved DNS interface"); err != nil || nativeNFT {
		return false, err
	}
	tproxyEnrolled, autoloadErr := d.autoloadKernelModulesLocked(ctx)
	if cfg.Intercept.Mode != model.InterceptTProxy {
		// Explicit opt-ins are still attempted, but their result is optional
		// outside TPROXY and must not classify activation failures.
		tproxyEnrolled, autoloadErr = false, nil
	}
	return tproxyEnrolled, d.tproxyPreflight(ctx, cfg, autoloadErr)
}

// prepareStartupAssetsLocked records topology and recovery evidence even when
// an earlier preflight already explains why interception is blocked.
func (d *Daemon) prepareStartupAssetsLocked(cfg *model.Config, timing startupTiming, blocked error) error {
	phase := timing.begin("geo databases")
	d.adoptLegacyGeo(cfg)
	d.reloadGeoLocked(cfg)
	timing.end("geo databases", phase, len(d.geo.errs) == 0)
	phase = timing.begin("LAN topology and neighbors")
	multiLAN := len(cfg.LAN.AdditionalInterfaces) != 0
	topology, topologyErr := d.readTopology(cfg)
	if topologyErr != nil {
		// Never substitute all configured interfaces when the snapshot that
		// decides eligibility is unavailable.
		d.neighbors = devices.Neighbors{Unique: map[string]devices.ARPBinding{}}
		if blocked == nil {
			blocked = fmt.Errorf("%w: %w", errProtectionPreflight, topologyErr)
		}
	} else {
		d.normalizeTopology(&topology, cfg.LAN)
		d.logIngress(topology.Ingress)
		d.neighbors = d.readNeighbors(topology.Ingress.Interfaces, multiLAN)
		if blocked == nil {
			// Activation consumes this exact snapshot instead of reading a
			// second topology that could disagree with the ARP set.
			d.startupTopology = &topology
		}
	}
	timing.end("LAN topology and neighbors", phase, topologyErr == nil)
	if err := d.checkNativeSRS(cfg); err != nil {
		// Expose missing assets even when an earlier check already blocked activation.
		d.startupNativeSRSRecovery = true
		if blocked == nil {
			blocked = atConfigStage(err, "native SRS recovery")
		}
	}
	return blocked
}

// tryStartupActivationLocked distinguishes a blocker that allows management
// recovery from a fatal startup error that Run must report.
func (d *Daemon) tryStartupActivationLocked(ctx context.Context, cfg *model.Config, nativeNFT, tproxyEnrolled bool, blocked error, activate func(context.Context, *model.Config) error) (blocker, fatal error) {
	if d.opt.NativeOpenWrt && !nativeNFT {
		if err := d.removeResidualNFTLocked(ctx); err != nil {
			return nil, err
		}
		if blocked == nil && cfg.Intercept.Mode == model.InterceptRedirect {
			// A previous scoped process used TPROXY. Remove stale entry jumps
			// before publishing REDIRECT, which would not overwrite mangle.
			blocked = atConfigStage(d.detachFirewallLocked(ctx, firewallStartupDetachTimeout), "detach residual interception rules")
		}
	}
	if blocked != nil {
		d.startupTopology = nil
		return blocked, nil
	}
	d.startingInterception = true
	err := activate(ctx, cfg)
	d.startingInterception = false
	if err != nil {
		if !d.startupActivationCanRecover(cfg, nativeNFT, tproxyEnrolled, err) {
			d.startupTopology = nil
			return nil, err
		}
		if errors.Is(err, geoip.ErrInvalidTree) {
			d.startupGeoRecovery = true
		}
	}
	d.startupTopology = nil
	return err, nil
}

// A rejected saved plan stays editable after residual rules are removed.
func startupSavedPlanRejected(err error) bool {
	for _, cause := range [...]error{
		errProtectionPreflight,
		compile.ErrIngressRuleBudget,
		compile.ErrOpenWrtScopeTopology,
		compile.ErrSubscriptionProfile,
		compile.ErrFakeIPPoolConflict,
		engine.ErrFakeIPStore,
		geoip.ErrInvalidTree,
	} {
		if errors.Is(err, cause) {
			return true
		}
	}
	return compile.RejectedSavedConnection(err) != nil
}

// Backend-specific failures permit recovery only where the saved plan or
// an incomplete installation can be corrected without exiting the daemon.
func (d *Daemon) startupActivationCanRecover(cfg *model.Config, nativeNFT, tproxyEnrolled bool, err error) bool {
	if startupSavedPlanRejected(err) || isScopedBindConflict(err, cfg.OpenWrtScope) {
		return true
	}
	if nativeNFT {
		return errors.Is(err, errInstallInterception) || errors.Is(err, errNFTPreflight) || errors.Is(err, errPolicyRouteAcquisition)
	}
	return (cfg.OpenWrtScope != nil && errors.Is(err, errInstallInterception)) ||
		(tproxyEnrolled && (d.planPending || errors.Is(err, errPolicyRouteAcquisition)))
}

// startManagementOnlyLocked cleans up even after cancellation, but never
// publishes readiness when the daemon is already stopping.
func (d *Daemon) startManagementOnlyLocked(ctx context.Context, cfg *model.Config, nativeNFT bool, started time.Time, blocked error) (<-chan struct{}, error) {
	d.stopInterceptionLocked()
	var detachErr error
	if nativeNFT {
		// Startup can follow an unclean stop of either backend. This is
		// separate from rejecting a draft over a running configuration.
		detachErr = errors.Join(d.removeResidualNFTLocked(context.Background()),
			d.detachResidualLegacyLocked(context.Background()))
		d.firewallRun.failed("startup_failed")
	} else {
		detachErr = d.detachFirewallLocked(context.Background(), firewallStartupDetachTimeout)
	}
	if detachErr != nil {
		return nil, atConfigStage(fmt.Errorf("detach residual interception rules: %w", detachErr), "detach residual interception rules")
	}
	d.planPending = false
	if ctx.Err() != nil {
		return nil, nil
	}
	d.startupBlocked = make(chan struct{})
	d.cfg = cfg
	d.live.Store(cfg)
	reason := configFailureReason(blocked)
	if d.scopeMayExist || d.routeReleasePending {
		d.startupFirewallCleanupPending = true
		d.log.Warn("management-only startup waiting for residual firewall cleanup", "reason", reason)
		d.audit("system", "Start keenProxy with pending firewall cleanup", "core", "warn", reason)
		// Retry promptly, then let periodic checks continue if nft is still unavailable.
		d.notifyFirewallChange("startup_cleanup")
	} else {
		d.log.Warn("keenProxy started without interception", "startup_elapsed_ms", time.Since(started).Milliseconds(), "reason", reason)
		d.reportManagementOnlyLocked(reason)
	}
	return d.startupBlocked, nil
}

// publishActiveStartupLocked signals readiness only after runtime state and
// DNS admission are visible.
func (d *Daemon) publishActiveStartupLocked(ctx context.Context, cfg *model.Config, started time.Time) {
	d.syncNativeSRSLocked(cfg)
	d.live.Store(cfg)
	d.publishClientsLocked(time.Now())
	dnsAddr := "inactive"
	if d.dns != nil {
		d.dnsAdmission.Resume()
		dnsAddr = d.dns.Addr()
	}
	d.log.Info("keenProxy started", "mode", cfg.Intercept.Mode, "sources", d.plan.SourceCount(), "dns", dnsAddr, "startup_elapsed_ms", time.Since(started).Milliseconds())
	d.audit("system", "Start keenProxy", "core", "ok",
		fmt.Sprintf("interception %s, sources %d, DNS %s", cfg.Intercept.Mode, d.plan.SourceCount(), dnsAddr))
	if ctx.Err() == nil && d.opt.OnStartupActive != nil {
		d.opt.OnStartupActive()
	}
}

// startDNS installs runtime matchers and opens both DNS transports before interception.
func (d *Daemon) startDNS(primaryIfIndex int) error {
	cfg := d.dnsListenerConfig()
	if cfg.BindInterface != "" {
		cfg.BindInterfaceIndex = primaryIfIndex
	}
	s := dnsfront.New(cfg)
	if err := s.Start(); err != nil {
		s.Close()
		return err
	}
	if cfg.UDPFallback.IsValid() {
		cfg.Listen = s.Addr() // exact ordinary inlet for the scoped listener's recursion guard
	}
	if err := d.startScopedDNS(cfg); err != nil {
		s.Close()
		return err
	}
	d.dns, d.dnsPolicy = s, d.cfg
	d.probeAddr.resolver = nil // a new resolver never inherits an ordinary cache entry
	d.dnsBoundIfIndex = cfg.BindInterfaceIndex
	return nil
}

func (d *Daemon) dnsListenerConfig() dnsfront.Config {
	var blocks []model.Group
	for _, g := range d.cfg.Groups {
		if !g.Disabled && g.Target == model.TargetBlock {
			blocks = append(blocks, g)
		}
	}
	m := lists.New(blocks)
	cfg := d.dnsConfig(d.cfg.DNS, d.cfg)
	d.featureMu.Lock()
	epoch := d.dnsStatusEpoch
	d.featureMu.Unlock()
	cfg.UDPFallback = dnsUDPFallbackEndpoint(d.cfg.DNS)
	if cfg.UDPFallback.IsValid() {
		cfg.UDPFallbackOtherListen = scopedDNSListen(d.cfg)
		cfg.UDPFallbackLocal = engine.LocalDelivery
		cfg.AllowUDPFallback = func(ctx context.Context) bool {
			gen, _ := ctx.Value(dnsQueryGenerationKey{}).(engine.Generation)
			return gen != (engine.Generation{}) && gen == d.eng.Generation()
		}
		cfg.OnUDPFallback = func() { d.recordUDPFallbackAttempt(epoch) }
	}
	cfg.Admission = &d.dnsAdmission
	if d.cfg.DNS.Route == "connection" {
		cfg.SnapshotQuery = d.snapshotDNSQuery
	}
	cfg.IPv4Only = len(d.cfg.LAN.AdditionalInterfaces) != 0
	cfg.Observe = d.observeDomainReply
	cfg.StripECH = compile.NewDomainMatcher(d.cfg).Match
	cfg.DropAAAA = true
	if len(d.cfg.FakeIPNames()) != 0 {
		// The DNS peer's address alone cannot identify its ingress. Bind both
		// listener transports to the sole LAN that owns this interception plan.
		cfg.IPv4Only = true
		cfg.BindInterface = d.cfg.LAN.Interface
		cfg.FakeIP = d.clientFakeIP
	}
	cfg.Blocked = func(name string) bool { return m.Domain(name) != lists.NoMatch }
	canary := d.cfg.DNS.FirefoxCanary
	cfg.BlockReason = func(name string) string {
		if canary && strings.EqualFold(strings.TrimSuffix(name, "."), "use-application-dns.net") {
			return "firefox-canary"
		}
		return d.filters.Match(name)
	}
	cfg.OnRoute = func(route string) { d.recordDNSRoute(epoch, route) }
	cfg.OnBlock = d.recordDNSBlock
	return cfg
}
