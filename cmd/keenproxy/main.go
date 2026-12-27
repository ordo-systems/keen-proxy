// Command keenproxy runs the router daemon with an embedded sing-box engine.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/api"
	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/fw4watch"
	"github.com/ordo-systems/keen-proxy/internal/platform/ndmhook"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
	"github.com/ordo-systems/keen-proxy/web"

	// Routers often lack a CA bundle. The Mozilla roots are used only when the
	// system has none, so HTTPS downloads (country databases, filter lists) work.
	_ "golang.org/x/crypto/x509roots/fallback"
	"golang.org/x/net/netutil"
)

// main exits with the status returned by run so deferred cleanup always executes.
func main() {
	os.Exit(run())
}

// run selects read-only disclosure, dry-run, synthetic demo, or the live router lifecycle
// and returns the process exit code.
func run() int {
	configPath := flag.String("config", "/opt/etc/keenproxy/config.yaml", "configuration file path")
	arpPath := flag.String("arp", "/proc/net/arp", "ARP table path")
	ruleSetDir := flag.String("rule-sets", "/opt/var/lib/keenproxy/rule-sets", "derived rule-set directory")
	dnsRuleSetDir := flag.String("dns-rule-sets", "", "ephemeral DNS rule-set directory (defaults to KEENPROXY_DNS_RULE_SETS or -rule-sets)")
	watch := flag.Duration("watch", 30*time.Second, "watchdog interval for firewall and device discovery")
	dryRun := flag.Bool("dry-run", false, "print the firewall plan without applying it")
	checkNFT := flag.Bool("check-nft", false, "validate a native nftables plan without applying it")
	verifyNFT := flag.Bool("verify-nft", false, "verify native nftables hooks and the TPROXY route without changing them")
	showSensitive := flag.Bool("show-sensitive", false, "include engine settings and rule sets in -dry-run output (may contain secrets)")
	iptables := flag.String("iptables", "/opt/sbin/iptables", "Entware iptables executable")
	restore := flag.String("iptables-restore", "/opt/sbin/iptables-restore", "Entware iptables-restore executable")
	uiDemo := flag.Bool("ui-demo", false, "serve synthetic UI demo data without changing network state")
	key := flag.Bool("key", false, "print the current panel token and exit")
	showURL := flag.Bool("url", false, "print the configured panel URL and exit")
	startupProtocol := flag.Bool("startup-state-protocol", false, "print the service readiness protocol version and exit")
	autoloadUpdateGuard := flag.Bool("autoload-update-guard", false, "load the opted-in Keenetic forwarding guard module and exit")

	flag.Parse()

	accessRequested := *key || *showURL
	nftRequested := *checkNFT || *verifyNFT
	otherMode := *startupProtocol || accessRequested || *dryRun || *uiDemo

	if nftRequested && ((*checkNFT && *verifyNFT) || otherMode || *autoloadUpdateGuard) {
		fmt.Fprintln(os.Stderr, "-check-nft and -verify-nft cannot be combined with other operation modes")
		return 1
	}
	if *showSensitive && !*dryRun {
		fmt.Fprintln(os.Stderr, "-show-sensitive requires -dry-run")
		return 1
	}

	if *autoloadUpdateGuard && otherMode {
		fmt.Fprintln(os.Stderr, "-autoload-update-guard cannot be combined with other operation modes")
		return 1
	}
	if *startupProtocol {
		fmt.Println("1")
		return 0
	}

	if err := rejectAccessConflict(*key, *showURL, *dryRun, *uiDemo); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if accessRequested {
		if err := discloseAccess(os.Stdout, *configPath, *key); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}

	effectiveDNSRuleSetDir := *dnsRuleSetDir
	if effectiveDNSRuleSetDir == "" {
		effectiveDNSRuleSetDir = os.Getenv("KEENPROXY_DNS_RULE_SETS")
	}

	if *dryRun {
		if err := printDryRun(*configPath, *arpPath, *ruleSetDir, effectiveDNSRuleSetDir, *showSensitive); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if nftRequested {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := inspectNFT(ctx, *configPath, *arpPath, *ruleSetDir, *verifyNFT, topology.ReadConfigTopology); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *autoloadUpdateGuard {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		fw := netfilter.NewFirewall()
		fw.IPTables = *iptables
		if err := daemon.AutoloadUpdateGuard(ctx, *configPath, fw); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}

	// Keep journals beside derived rule sets; the UI demo uses memory only.
	journalDir := filepath.Join(filepath.Dir(*ruleSetDir), "journal")
	if *uiDemo {
		journalDir = ""
	}
	journals := journal.NewSet(journalDir)
	defer func() {
		if err := journals.Flush(); err != nil {
			fmt.Fprintf(os.Stderr, "keenproxy: flush journals: %v\n", err)
		}
		for _, j := range journals {
			j.Close()
		}
	}()
	log := slog.New(journal.NewHandler(slog.NewTextHandler(os.Stderr, nil), journals[journal.System]))

	cfg, err := configstore.Load(*configPath)
	if err != nil {
		log.Error("configuration", "stage", "load", "reason", configstore.DiagnosticReason(err))
		return 1
	}
	journals.SetLogLevel(cfg.System.LogLevel)
	if *uiDemo {
		if err := serveAPI(ctx, cfg.API, demo.New(cfg), nil, log, nil); err != nil {
			log.Error("web interface", "err", err)
			return 1
		}
		return 0
	}

	fw := netfilter.NewFirewall()
	fw.IPTables, fw.Restore = *iptables, *restore
	var onStartupActive func()
	var onStartupBlocked func()
	var onAPIListening func(context.Context)
	// Keep the environment variable compatible with existing service controllers.
	if path := os.Getenv("KEENPROXY_STARTUP_STATE_FILE"); path != "" {
		state := make(chan string, 1)
		listening := make(chan context.Context, 1)
		// One initial outcome comes from Run, whose callbacks execute under its lock.
		onStartupActive = func() { state <- "active" }
		onStartupBlocked = func() { state <- "management-only" }
		onAPIListening = func(ctx context.Context) { listening <- ctx }
		go publishStartupState(ctx, state, listening, path, log)
	}
	nativeOpenWrt := os.Getenv("KEENPROXY_FW4_EVENTS") == "1"
	panelConfig := cfg.API
	d := daemon.New(daemon.Options{
		ConfigPath: *configPath, ARPPath: *arpPath, RuleSetDir: *ruleSetDir, DNSRuleSetDir: effectiveDNSRuleSetDir, WatchInterval: *watch,
		InitialConfig: cfg,
		Firewall:      fw, Log: log, Journals: journals, SingBoxLog: singBoxLog(journals[journal.System], log),
		NativeOpenWrt:    nativeOpenWrt,
		OnStartupActive:  onStartupActive,
		OnStartupBlocked: onStartupBlocked,
	})
	hook, err := ndmhook.Start(*configPath, d.NotifyFirewallChange, log)
	if err != nil {
		log.Warn("netfilter event hook unavailable; polling remains active", "err", err)
	} else if hook != nil {
		log.Info("netfilter event hook enabled; polling remains active")
	}
	defer hook.Close()
	// Use fw4 events for the OpenWrt controller or explicit native backend;
	// do not compete with an installed NDM hook.
	if hook == nil && (nativeOpenWrt || cfg.Firewall.EffectiveBackend() == model.FirewallBackendNFTables) {
		closeWatch, err := fw4watch.Start(d.NotifyFW4Change, log)
		if err != nil {
			log.Warn("firewall4 events unavailable; polling remains active", "err", err)
		} else {
			defer closeWatch()
		}
	}
	updates := update.NewManaged(*configPath, log)
	go updates.Run(ctx)
	// A management API failure must not stop the independent routing daemon.
	go func() {
		if err := serveAPI(ctx, panelConfig, d, updates, log, onAPIListening); err != nil {
			log.Error("web interface failed to start", "err", err)
		}
	}()
	if err := d.Run(ctx); err != nil {
		return 1
	}
	return 0
}

// singBoxLog exposes a retained pipe to each engine instance and mirrors its
// output into the system journal and stderr. Linux uses /proc/self/fd.
func singBoxLog(j *journal.Journal, log *slog.Logger) string {
	r, w, err := os.Pipe()
	if err != nil {
		log.Warn("sing-box logs will not be collected", "err", err)
		return ""
	}
	go journal.ReadSingBox(r, j, os.Stderr)
	singBoxPipe = w
	return engine.PipeLogPath(w.Fd())
}

// singBoxPipe retains the writer so garbage collection cannot close the descriptor.
var singBoxPipe *os.File //nolint:unused // Retains the writer so GC cannot close the pipe descriptor.

// publishStartupState waits for a positive startup result from Run. Active
// interception does not depend on the API; a parked daemon needs a bound API.
func publishStartupState(ctx context.Context, state <-chan string, listening <-chan context.Context, path string, log *slog.Logger) {
	var mode string
	select {
	case <-ctx.Done():
		return
	case mode = <-state:
	}
	if mode == "management-only" {
		select {
		case <-ctx.Done():
			return
		case apiCtx := <-listening:
			if apiCtx.Err() != nil {
				return
			}
		}
	}
	if ctx.Err() != nil {
		return
	}
	if err := writeStartupState(path, mode); err != nil {
		log.Warn("could not report startup state", "state", mode, "err", err)
	}
}

func writeStartupState(path, mode string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".startup-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = fmt.Fprintf(f, "%s %d\n", mode, os.Getpid())
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

// panelMaxConnections bounds simultaneous accepted panel sockets so the
// management listener cannot exhaust the process file descriptor budget
// shared with the routing engine.
const panelMaxConnections = 64

// serveAPI serves management requests using the startup listener and credentials.
// Load the key pair before binding so an unusable HTTPS panel is never ready.
func serveAPI(ctx context.Context, cfg model.API, d api.Daemon, updates *update.Manager, log *slog.Logger, onListening func(context.Context)) error {
	return serveAPIWithLimit(ctx, cfg, d, updates, log, onListening, panelMaxConnections)
}

func serveAPIWithLimit(ctx context.Context, cfg model.API, d api.Daemon, updates *update.Manager, log *slog.Logger, onListening func(context.Context), maxConnections int) error {
	scheme := panelScheme(cfg)
	var tlsConfig *tls.Config
	if scheme == "https" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			// Don't copy private file paths into the journal.
			var pathErr *os.PathError
			if errors.As(err, &pathErr) {
				err = pathErr.Err
			}
			return fmt.Errorf("load panel TLS key pair: %w", err)
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}
	token, created, err := api.LoadToken(cfg.TokenFile)
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}
	if created {
		log.Info("web interface login token created", "file", cfg.TokenFile)
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           (&api.Server{D: d, Token: token, UI: web.FS(), Log: log, Updates: updates}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second, // File conversion routes set their own deadline.
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    32 << 10,
		TLSConfig:         tlsConfig,
	}
	ln, err := listenPanel(ctx, srv.Addr, log)
	if err != nil {
		return err
	}
	if maxConnections > 0 {
		ln = netutil.LimitListener(ln, maxConnections)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	log.Info("web interface", "addr", (&url.URL{Scheme: scheme, Host: ln.Addr().String()}).String())
	if onListening != nil {
		onListening(ctx)
	}
	if tlsConfig != nil {
		// ServeTLS uses the key pair already loaded into TLSConfig.
		err = srv.ServeTLS(ln, "", "")
	} else {
		err = srv.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// printDryRun compiles the candidate without enabling interception or publishing files.
func printDryRun(configPath, arpPath, ruleSetDir, dnsRuleSetDir string, showSensitive bool) error {
	out, err := dryRunOutputWithDNSDir(configPath, arpPath, ruleSetDir, dnsRuleSetDir, showSensitive, topology.ReadConfigTopology)
	if err != nil {
		return err
	}
	return writeDryRun(os.Stdout, out, ruleSetDir, dnsRuleSetDir, showSensitive)
}

// writeDryRun keeps ordinary validation output free of raw connection profiles.
func writeDryRun(w io.Writer, out compile.Output, ruleSetDir, dnsRuleSetDir string, showSensitive bool) error {
	var batch string
	if out.Plan.Backend == model.FirewallBackendNFTables {
		var err error
		batch, err = out.Plan.NFTBatch()
		if err != nil {
			if showSensitive {
				return err
			}
			return errors.New("render native nftables firewall plan failed")
		}
	}
	if showSensitive {
		fmt.Fprintln(w, "# sing-box")
		fmt.Fprintln(w, string(out.SingBox))
		names := make([]string, 0, len(out.RuleSets))
		for name := range out.RuleSets {
			names = append(names, name)
		}
		sort.Strings(names)
		effectiveDNSDir := dnsRuleSetDir
		if effectiveDNSDir == "" {
			effectiveDNSDir = ruleSetDir
		}
		for _, name := range names {
			dir := ruleSetDir
			if compile.IsDNSRuleSetFilename(name) {
				dir = effectiveDNSDir
			}
			fmt.Fprintf(w, "\n# %s/%s\n%s\n", dir, name, out.RuleSets[name])
		}
	}
	if batch != "" {
		// The installer consumes the raw transaction up to EOF.
		_, err := fmt.Fprintf(w, "# nft -f -\n%s", batch)
		return err
	}
	fmt.Fprintln(w, "\n# iptables-restore --noflush")
	fmt.Fprint(w, out.Plan.Render())
	fmt.Fprintln(w, "\n# jumps")
	for _, j := range out.Plan.Jumps() {
		fmt.Fprintf(w, "iptables -t %s -I %s 1 -j %s\n", j.Table, j.From, j.To)
	}
	return nil
}

// dryRunOutput validates saved configurations for the installer as well as the
// CLI. Like startup, it preserves Direct bindings while a WAN address is absent.
// Only Apply checks current assignment. Protected destinations remain required.
func dryRunOutput(configPath, arpPath, ruleSetDir string, showSensitive bool, readTopology func(*model.Config) (topology.Topology, error)) (compile.Output, error) {
	return dryRunOutputWithDNSDir(configPath, arpPath, ruleSetDir, "", showSensitive, readTopology)
}

func dryRunOutputWithDNSDir(configPath, arpPath, ruleSetDir, dnsRuleSetDir string, showSensitive bool, readTopology func(*model.Config) (topology.Topology, error)) (compile.Output, error) {
	reject := func(err error, reason string) (compile.Output, error) {
		if showSensitive {
			return compile.Output{}, err
		}
		return compile.Output{}, errors.New(reason)
	}
	cfg, err := configstore.Load(configPath)
	if err != nil {
		return reject(err, "load configuration: "+configstore.DiagnosticReason(err))
	}
	return compileDryRun(cfg, configPath, arpPath, ruleSetDir, dnsRuleSetDir, reject, readTopology)
}

func compileDryRun(cfg *model.Config, configPath, arpPath, ruleSetDir, dnsRuleSetDir string, reject func(error, string) (compile.Output, error), readTopology func(*model.Config) (topology.Topology, error)) (compile.Output, error) {
	if err := daemon.ValidateDNSRouterVPN(cfg, nil); err != nil {
		return reject(err, "validate outbound VPN interface for DNS failed")
	}
	topology, err := readTopology(cfg)
	if err != nil {
		const stage = "read protected IPv4 destinations"
		return reject(fmt.Errorf("%s: %w", stage, err), stage+" failed")
	}
	if topology.ScopeUnavailable != "" {
		reason := "OpenWrt scope unavailable: check the configured ingress and DNS listen address"
		if topology.ScopeCarrierConflict {
			reason = "OpenWrt scope unavailable: the selected tunnel is configured as a WAN"
		}
		return reject(fmt.Errorf("OpenWrt scope unavailable: %s", topology.ScopeUnavailable), reason)
	}
	if topology.Ingress.Interfaces == nil {
		topology.Ingress.Interfaces = cfg.LAN.IngressInterfaces()
	}
	var neighbors devices.Neighbors
	if arpPath != "" {
		neighbors, _ = devices.ReadARP(arpPath, topology.Ingress.Interfaces, len(cfg.LAN.AdditionalInterfaces) != 0)
	}
	out, err := compile.Compile(compile.Input{
		Config: cfg, Neighbors: neighbors, RuleSetDir: ruleSetDir,
		DNSRuleSetDir:     dnsRuleSetDir,
		NativeRuleSetDir:  model.NativeRuleSetDir(configPath),
		ProtectedPrefixes: topology.ProtectedPrefixes, IngressInterfaces: topology.Ingress.Interfaces,
	})
	switch {
	case err == nil:
		return out, nil
	case errors.Is(err, compile.ErrIngressRuleBudget):
		return reject(err, compile.ErrIngressRuleBudget.Error())
	case errors.Is(err, compile.ErrOpenWrtScopeTopology):
		return reject(err, compile.ErrOpenWrtScopeTopology.Error())
	case errors.Is(err, compile.ErrSubscriptionProfile):
		return reject(err, compile.ErrSubscriptionProfile.Error())
	case compile.RejectedSavedConnection(err) != nil:
		return reject(err, err.Error())
	default:
		return reject(err, "compile configuration: rejected routing or connection settings")
	}
}
