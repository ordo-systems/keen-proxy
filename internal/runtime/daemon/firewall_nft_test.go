package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

type nativeLifecycleRunner struct {
	watchdogRunner
	preflightErr, commitErr error
	detachErr               error
	legacyProbe             string
	legacyProbeErr          error
	legacyRestoreErr        error
	legacyChecks            int
	nftChecks, nftCommits   int
	malformed               bool
	installed               bool
	scopePresent            bool
	scopeWrites             int
	legacyJumps             bool
	dnsPort                 uint16
	lastNFTBatch            string
	waitForCheck            bool
	waitForApply            bool
	onCommit                func(string)
}

func (r *nativeLifecycleRunner) Capture(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "nft" && slices.Equal(args, []string{"list", "tables"}) {
		tables := "table inet fw4\n"
		if r.installed {
			tables += "table ip keenproxy\n"
		}
		if r.scopePresent {
			tables += "table ip keenproxy_scope\n"
		}
		return []byte(tables), nil
	}
	if name == "nft" && slices.Equal(args, []string{"-a", "list", "table", "ip", "keenproxy"}) && r.installed {
		return []byte("table ip keenproxy { # handle 42\n\tcomment \"keenproxy-managed-v1\"\n}\n"), nil
	}
	if name == "nft" && slices.Equal(args, []string{"-j", "-a", "list", "tables"}) {
		if r.waitForCheck {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if r.malformed {
			return []byte(`{"unexpected":"synthetic-private-nft-output"}`), nil
		}
		objects := `{"table":{"family":"inet","name":"fw4","handle":1}}`
		if r.installed {
			objects += `,{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}`
		}
		if r.scopePresent {
			objects += `,{"table":{"family":"ip","name":"keenproxy_scope","handle":43,"comment":"administrator-owned"}}`
		}
		if r.legacyJumps {
			objects += `,{"table":{"family":"ip","name":"nat","handle":44}}`
		}
		return []byte(`{"nftables":[` + objects + `]}`), nil
	}
	if name == "nft" && slices.Equal(args, []string{"-j", "-a", "-s", "list", "table", "ip", "nat"}) && r.legacyJumps {
		return []byte(`{"nftables":[
		  {"table":{"family":"ip","name":"nat","handle":44}},
		  {"chain":{"family":"ip","table":"nat","name":"PREROUTING","hook":"prerouting","type":"nat","prio":-100,"policy":"accept"}},
		  {"chain":{"family":"ip","table":"nat","name":"KEENPROXY_TCP"}},
		  {"rule":{"family":"ip","table":"nat","chain":"PREROUTING","expr":[{"jump":{"target":"KEENPROXY_TCP"}}]}}
		]}`), nil
	}
	if name == "nft" && slices.Equal(args, []string{"-j", "-a", "-s", "list", "table", "ip", "keenproxy"}) && r.installed {
		json := nftLifecycleInstalled
		if !strings.Contains(r.lastNFTBatch, "th dport 53 redirect to :") {
			// A plan with no eligible ingress has the DNS base chain and
			// conntrack bypass, but no DNS REDIRECT rule.
			json, _, _ = strings.Cut(json, ",\n  {\"rule\":{\"family\":\"ip\",\"table\":\"keenproxy\",\"chain\":\"dns\",\"handle\":5")
			json += "]}"
		}
		if r.dnsPort != 0 {
			json = strings.Replace(json, `"port":1053`, `"port":`+strconv.Itoa(int(r.dnsPort)), 1)
		}
		return []byte(json), nil
	}
	return nil, errors.New("unexpected firewall query")
}

func (r *nativeLifecycleRunner) Run(ctx context.Context, input, name string, args ...string) error {
	if name != "nft" {
		if name == r.legacyProbe {
			if r.legacyProbeErr != nil || len(args) < 4 {
				return r.legacyProbeErr
			}
		}
		if name == "iptables-restore" && r.legacyRestoreErr != nil {
			if slices.Contains(args, "--test") {
				r.legacyChecks++
			}
			return r.legacyRestoreErr
		}
		if r.detachErr != nil && slices.Contains(args, "-D") {
			return r.detachErr
		}
		return r.watchdogRunner.Run(ctx, input, name, args...)
	}
	if input == "" {
		if slices.Equal(args, []string{"list", "table", "ip", "keenproxy_scope"}) && r.scopePresent {
			return nil
		}
		return errors.New("no separate scope table")
	}
	if slices.Contains(args, "-c") {
		r.nftChecks++
		return r.preflightErr
	}
	if strings.Contains(input, "table ip keenproxy_scope") {
		r.scopeWrites++
		r.scopePresent = false
		return nil
	}
	r.nftCommits++
	if r.waitForApply {
		<-ctx.Done()
		return ctx.Err()
	}
	if r.onCommit != nil {
		r.onCommit(input)
	}
	if r.commitErr == nil {
		r.installed = strings.Contains(input, "create table ip keenproxy ")
		r.lastNFTBatch = input
	}
	return r.commitErr
}

func TestReverseFirewallPreflightPreservesNativeInstallation(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		missing, detachPending bool
	}{
		{name: "restore_test_fails"},
		{name: "iptables_missing", missing: true},
		{name: "iptables_missing_with_pending_detach", missing: true, detachPending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			ctx := t.Context()
			cfg := quietConfig(t)
			cfg.Firewall.Backend = model.FirewallBackendNFTables
			cfg.LAN.Interface = "br-lan"
			port := freeTCPPort(t)
			cfg.DNS.Listen = "127.0.0.1:" + strconv.Itoa(int(port))
			path := writeSavedConfig(t, cfg)
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			runner := &nativeLifecycleRunner{dnsPort: port, legacyProbe: filepath.Join(t.TempDir(), "iptables")}
			d := newMemoryDaemon(t, path, runner)
			d.opt.Firewall.IPTables = runner.legacyProbe
			d.runCtx = ctx
			t.Cleanup(d.shutdown)
			d.mu.Lock()
			blocked, err := d.startLocked(ctx, d.applyLocked)
			d.mu.Unlock()
			before := d.FirewallStatus(ctx)
			if err != nil || blocked != nil || before.State != "active" || before.Generation == nil {
				t.Fatalf("start native: blocked=%t err=%v status=%+v", blocked != nil, err, before)
			}
			d.planDetachPending = tc.detachPending
			before = d.FirewallStatus(ctx)
			core, dns := d.eng.Generation(), d.Status(ctx).DNS
			// A failed migration must not touch any held route lease either.
			releases := 0
			d.routeRelease = func() error { releases++; return nil }
			failure := errors.New("synthetic validation rejection")
			if tc.missing {
				runner.legacyProbeErr = &exec.Error{Name: runner.legacyProbe, Err: exec.ErrNotFound}
				failure = exec.ErrNotFound
			} else {
				runner.legacyRestoreErr = failure
			}
			next := d.Config()
			next.Firewall.Backend = model.FirewallBackendIPTables
			next.DNS.Listen = "127.0.0.1:0"
			err = d.Apply(ctx, next)
			if !errors.Is(err, failure) {
				t.Fatalf("reverse migration error = %v; want %v", err, failure)
			}
			got := d.FirewallStatus(ctx)
			if !runner.installed || runner.nftCommits != 1 || got.State != before.State || got.Backend != "nftables" ||
				got.Generation == nil || *got.Generation != *before.Generation || d.eng.Generation() != core ||
				d.Status(ctx).DNS != dns || releases != 0 || d.Config().Revision != next.Revision {
				t.Fatalf("rejected migration disturbed native runtime: installed=%t commits=%d releases=%d status=%+v",
					runner.installed, runner.nftCommits, releases, got)
			}
			wantChecks := 1
			if tc.missing {
				wantChecks = 0
			}
			if runner.legacyChecks != wantChecks {
				t.Fatalf("unexpected iptables-restore dry-check count %d", runner.legacyChecks)
			}
			if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, saved) {
				t.Fatalf("rejected migration changed saved configuration: %v", err)
			}
		})
	}
}

func TestNativeSingleIngressRecoversAfterInterfaceAppears(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.Firewall.Backend = model.FirewallBackendNFTables
	cfg.LAN.Interface = "br-lan"
	port := freeTCPPort(t)
	cfg.DNS.Listen = "127.0.0.1:" + strconv.Itoa(int(port))
	runner := &nativeLifecycleRunner{dnsPort: port}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	d.opt.Firewall.IPTables = filepath.Join(t.TempDir(), "no-iptables")
	d.runCtx = ctx
	t.Cleanup(d.shutdown)
	eligible := []string{}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: eligible}}, nil
	}
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	if got := d.FirewallStatus(ctx); err != nil || blocked != nil || got.State != "incomplete" ||
		got.TablePresent == nil || !*got.TablePresent || d.Status(ctx).Firewall {
		t.Fatalf("native startup without eligible interface: status=%+v blocked=%t err=%v", got, blocked != nil, err)
	}
	eligible = []string{"br-lan"}
	d.watch(ctx)
	if got := d.FirewallStatus(ctx); got.State != "active" || !got.Hooks["dns"] || !d.Status(ctx).Firewall || runner.nftCommits != 2 {
		t.Fatalf("native firewall did not adopt the newly eligible ingress: status=%+v commits=%d", got, runner.nftCommits)
	}
}

func TestNativeFailedRollbackDetachesNewlyIneligibleIngress(t *testing.T) {
	for _, tc := range []struct {
		name        string
		provider    bool
		detachFails bool
	}{
		{name: "unchanged eligibility preserves atomic fallback"},
		{name: "provider failover detaches stale ingress", provider: true},
		{name: "failed detach is retried before restoration", provider: true, detachFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			ctx := t.Context()
			cfg := quietConfig(t)
			cfg.Firewall.Backend = model.FirewallBackendNFTables
			cfg.LAN.Interface = "br-lan"
			port := freeTCPPort(t)
			cfg.DNS.Listen = "127.0.0.1:" + strconv.Itoa(int(port))
			runner := &nativeLifecycleRunner{dnsPort: port}
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
			d.opt.Firewall.IPTables = filepath.Join(t.TempDir(), "no-iptables")
			t.Cleanup(d.shutdown)
			selection := topology.IngressSelection{Interfaces: []string{"br-lan"}}
			if tc.detachFails {
				selection.Interfaces = []string{}
			}
			d.readTopology = func(read *model.Config) (topology.Topology, error) {
				if read.LAN.Interface == "br-draft" {
					return topology.Topology{Ingress: topology.IngressSelection{Interfaces: []string{}}}, nil
				}
				return topology.Topology{Ingress: selection}, nil
			}
			if err := d.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}

			commitFailure := errors.New("native atomic commit failed")
			runner.commitErr = commitFailure
			selection.Interfaces = []string{"br-lan"}
			runner.onCommit = func(input string) {
				switch runner.nftCommits {
				case 2:
					if tc.detachFails {
						// The draft can commit before the command reports failure.
						runner.installed, runner.lastNFTBatch = true, input
					}
					if tc.provider {
						selection = topology.IngressSelection{Interfaces: []string{},
							Skipped: []topology.IngressSkip{{Interface: "br-lan", Reason: "provider default route"}}}
					}
				case 4: // First detach after both the candidate and rollback failed.
					if !tc.detachFails {
						runner.commitErr = nil
					}
				}
			}
			draft := d.Config()
			draft.DNS.FirefoxCanary = !draft.DNS.FirefoxCanary
			if tc.provider && !tc.detachFails {
				// This failed draft would not have intercepted on the old
				// LAN; the stale table can only come from the prior plan.
				draft.LAN.Interface = "br-draft"
			}
			var rollback *ApplyRollbackError
			if err := d.Apply(ctx, draft); !errors.Is(err, commitFailure) || !errors.As(err, &rollback) {
				t.Fatalf("Apply returned %v, want the failed rollback and original commit error", err)
			}
			if rollback.detachFailed != tc.detachFails || runner.installed != (!tc.provider || tc.detachFails) {
				t.Fatalf("rollback: unsafe old table installed=%t, detach failed=%t", runner.installed, rollback.detachFailed)
			}
			if d.Config().DNS.FirefoxCanary != cfg.DNS.FirefoxCanary {
				t.Fatal("draft config became active")
			}
			if !tc.provider {
				if runner.nftCommits != 3 {
					t.Fatal("safe same-backend rollback removed the previous table")
				}
				runner.commitErr = nil
				return
			}
			if tc.detachFails {
				d.checkFirewallEvent(ctx, "fw4_event")
				if !runner.installed || runner.nftCommits != 5 {
					t.Fatalf("retry bypassed the failed detach: installed=%t attempts=%d", runner.installed, runner.nftCommits)
				}
			}
			runner.commitErr = nil
			d.watch(ctx)
			_, applied, ok, _ := d.AppliedIngress()
			if !runner.installed || !ok || len(applied.Interfaces) != 0 ||
				strings.Contains(runner.lastNFTBatch, "th dport 53 redirect to :") {
				t.Fatalf("watchdog restored a stale ingress: installed=%t ingress=%+v known=%t", runner.installed, applied, ok)
			}
		})
	}
}

func TestLegacyOpenWrtStartupDoesNotRequireNFTJSON(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	runner := &nativeLifecycleRunner{malformed: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	d.opt.NativeOpenWrt = true
	d.runCtx = ctx
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	got := d.FirewallStatus(ctx)
	if blocked != nil || err != nil || got.Backend != "iptables" || got.State != "active" || runner.applyCalls != 1 {
		t.Fatalf("legacy fw4 startup needed native JSON support: blocked=%t err=%v status=%+v applies=%d",
			blocked != nil, err, got, runner.applyCalls)
	}
}

func TestNativeMigrationRollbackKeepsLegacyFirewall(t *testing.T) {
	for _, stage := range []string{"foreign_scope", "preflight", "compatibility_jump", "commit"} {
		t.Run(stage, func(t *testing.T) {
			holdMemoryLimit(t)
			ctx := t.Context()
			cfg := quietConfig(t)
			cfg.LAN.Interface = "br-lan"
			path := writeSavedConfig(t, cfg)
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			runner := &nativeLifecycleRunner{watchdogRunner: watchdogRunner{missing: true}}
			d := newMemoryDaemon(t, path, runner)
			d.runCtx = ctx
			t.Cleanup(d.shutdown)
			d.mu.Lock()
			blocked, err := d.startLocked(ctx, d.applyLocked)
			d.mu.Unlock()
			if err != nil || blocked != nil {
				t.Fatalf("start legacy: blocked=%t, err=%v", blocked != nil, err)
			}
			before := d.FirewallStatus(ctx)
			core, dns := d.eng.Generation(), d.Status(ctx).DNS
			listener := d.dns
			failure := errors.New("synthetic native " + stage + " failure")
			switch stage {
			case "foreign_scope":
				runner.scopePresent = true
			case "preflight":
				runner.preflightErr = failure
			case "compatibility_jump":
				d.opt.Firewall.IPTables = availableIPTablesLegacy(t)
				runner.legacyJumps = true
			case "commit":
				runner.commitErr = failure
				runner.onCommit = func(string) {
					if !runner.missing {
						t.Error("attempted native install while the legacy jump was still attached")
					}
				}
			}
			next := d.Config()
			next.Firewall.Backend = model.FirewallBackendNFTables
			// Pin the legacy listener's original port-zero address to a fixed
			// port; the legacy listener holds the port until Apply closes it.
			runner.dnsPort = netip.MustParseAddrPort(dns).Port()
			next.DNS.Listen = dns
			err = d.Apply(ctx, next)
			if stage == "foreign_scope" {
				if err == nil || !strings.Contains(err.Error(), "keenproxy_scope") ||
					!runner.scopePresent || runner.scopeWrites != 0 {
					t.Fatalf("migration did not safely reject the foreign scope: %v", err)
				}
			} else if stage == "compatibility_jump" {
				if err == nil || !strings.Contains(err.Error(), "KEENPROXY_TCP") ||
					runner.nftCommits != 0 || runner.scopeWrites != 0 || !runner.legacyJumps {
					t.Fatalf("migration did not safely reject reachable nft compatibility jump: %v, commits=%d", err, runner.nftCommits)
				}
			} else if !errors.Is(err, failure) {
				t.Fatalf("native migration returned %v, want %v", err, failure)
			}
			if d.Config().DNS.Listen != cfg.DNS.Listen || d.Status(ctx).DNS == "" {
				t.Fatalf("failed migration did not restore legacy DNS listener: config=%q status=%q",
					d.Config().DNS.Listen, d.Status(ctx).DNS)
			}
			got := d.FirewallStatus(ctx)
			if got.State != "active" || got.Backend != "iptables" || runner.missing || d.Config().Firewall.EffectiveBackend() != "iptables" {
				t.Fatalf("legacy firewall not restored: %+v, legacy jump missing=%t", got, runner.missing)
			}
			if stage == "foreign_scope" || stage == "preflight" {
				wantChecks := 0
				if stage == "preflight" {
					wantChecks = 1
				}
				if runner.nftChecks != wantChecks || runner.nftCommits != 0 || runner.applyCalls != 1 ||
					d.eng.Generation() != core || d.dns != listener || d.Status(ctx).DNS != dns || *before.Generation != *got.Generation {
					t.Fatal("preflight rejection disturbed active legacy dependencies")
				}
			} else if stage == "commit" && (runner.nftCommits != 1 || runner.applyCalls != 2) {
				t.Fatalf("expected one failed native commit then one legacy restore, got nft=%d legacy=%d", runner.nftCommits, runner.applyCalls)
			}
			if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, saved) {
				t.Fatalf("failed migration changed saved configuration: %v", err)
			}
		})
	}
}

// The executable is only used for LookPath; the runner models its own xtables namespace.
func availableIPTablesLegacy(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "iptables-legacy")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNativeStartupChecksCompatibilityJumps(t *testing.T) {
	for _, tc := range []struct {
		name             string
		legacy, residual bool
	}{
		{name: "native_only_clean"},
		{name: "native_only_compatibility_jump", residual: true},
		{name: "legacy_detach_clean", legacy: true},
		{name: "legacy_detach_leaves_compatibility_jump", legacy: true, residual: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			cfg := quietConfig(t)
			cfg.Firewall.Backend = model.FirewallBackendNFTables
			cfg.LAN.Interface = "br-lan"
			port := freeTCPPort(t)
			cfg.DNS.Listen = "127.0.0.1:" + strconv.Itoa(int(port))
			runner := &nativeLifecycleRunner{legacyJumps: tc.residual, dnsPort: port}
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
			d.opt.NativeOpenWrt = true
			d.opt.Firewall.IPTables = filepath.Join(t.TempDir(), "no-iptables")
			if tc.legacy {
				d.opt.Firewall.IPTables = availableIPTablesLegacy(t)
			}
			d.runCtx = t.Context()
			t.Cleanup(d.shutdown)
			d.mu.Lock()
			blocked, err := d.startLocked(t.Context(), d.applyLocked)
			d.mu.Unlock()
			if tc.residual {
				if err == nil || !strings.Contains(err.Error(), "KEENPROXY_TCP") ||
					runner.nftCommits != 0 || runner.scopeWrites != 0 || !runner.legacyJumps {
					t.Fatalf("legacy compatibility jump did not block native install: %v, commits=%d", err, runner.nftCommits)
				}
			} else if err != nil || blocked != nil || d.FirewallStatus(t.Context()).State != "active" ||
				runner.nftCommits != 1 || runner.scopeWrites != 0 {
				t.Fatalf("clean native-only startup: %v, blocked=%t commits=%d scope writes=%d",
					err, blocked != nil, runner.nftCommits, runner.scopeWrites)
			} else {
				// A foreign scope may appear later. Shutdown must only remove
				// the table this backend installed.
				runner.scopePresent = true
				d.shutdown()
				if runner.installed || !runner.scopePresent || runner.scopeWrites != 0 || runner.nftCommits != 2 {
					t.Fatalf("shutdown did not preserve the foreign scope: native=%t scope=%t scope writes=%d commits=%d",
						runner.installed, runner.scopePresent, runner.scopeWrites, runner.nftCommits)
				}
			}
			if runner.applyCalls != 0 {
				t.Fatalf("native startup installed iptables rules: %d", runner.applyCalls)
			}
			if runner.missing != tc.legacy {
				t.Fatalf("legacy detach occurred = %t, executable available = %t", runner.missing, tc.legacy)
			}
		})
	}
}

func TestNativeStartupUsesNftPreflightInsteadOfIptablesModules(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Firewall.Backend = model.FirewallBackendNFTables
	cfg.DNS.Listen = "127.0.0.1:" + strconv.Itoa(int(freeTCPPort(t)))
	cfg.Intercept.Mode = model.InterceptTProxy
	path := writeSavedConfig(t, cfg)
	runner := &nativeLifecycleRunner{preflightErr: errors.New("kernel lacks native tproxy")}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	d.runCtx = t.Context()
	d.opt.Firewall.IPTables = filepath.Join(t.TempDir(), "no-iptables")
	d.moduleAutoload = func(context.Context, string) (bool, error) {
		t.Error("native startup attempted firmware module autoload")
		return false, nil
	}
	if err := os.WriteFile(path+".autoload-tproxy", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		t.Error("native startup attempted iptables TPROXY probe")
		return kmods.TProxyReadiness{}
	}
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked == nil || runner.nftChecks != 1 || runner.nftCommits != 0 || runner.applyCalls != 0 {
		t.Fatalf("expected management-only startup after failed native check: blocked=%t, checks=%d commits=%d legacy=%d err=%v",
			blocked != nil, runner.nftChecks, runner.nftCommits, runner.applyCalls, err)
	}
}

func TestBlockedNativeStartupDetachesResidualLegacyJumps(t *testing.T) {
	for _, failDetach := range []bool{false, true} {
		name := "detached"
		if failDetach {
			name = "detach_fails"
		}
		t.Run(name, func(t *testing.T) {
			holdMemoryLimit(t)
			ctx := t.Context()
			cfg := quietConfig(t)
			cfg.Firewall.Backend = model.FirewallBackendNFTables
			cfg.DNS.Listen = "127.0.0.1:" + strconv.Itoa(int(freeTCPPort(t)))
			runner := &nativeLifecycleRunner{preflightErr: errors.New("native kernel support unavailable")}
			if failDetach {
				runner.detachErr = errors.New("synthetic legacy detach failed")
			}
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
			t.Cleanup(d.shutdown)
			// LookPath checks availability before the fake firewall runner handles commands.
			d.opt.Firewall.IPTables = filepath.Join(t.TempDir(), "iptables")
			if err := os.WriteFile(d.opt.Firewall.IPTables, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			d.mu.Lock()
			blocked, err := d.startLocked(ctx, d.applyLocked)
			d.mu.Unlock()
			if failDetach {
				if blocked != nil || !errors.Is(err, runner.detachErr) || runner.missing {
					t.Fatalf("failed detach did not block startup: blocked=%t jump missing=%t err=%v", blocked != nil, runner.missing, err)
				}
			} else if err != nil || blocked == nil || !runner.missing {
				t.Fatalf("residual legacy jump survived native startup: blocked=%t jump missing=%t err=%v", blocked != nil, runner.missing, err)
			}
			if runner.nftCommits != 0 || runner.applyCalls != 0 {
				t.Fatal("startup rejection attempted to install interception")
			}
		})
	}
}

func TestNativeStartupRejectsForeignScopeWithoutRemovingIt(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Firewall.Backend = model.FirewallBackendNFTables
	cfg.DNS.Listen = "127.0.0.1:" + strconv.Itoa(int(freeTCPPort(t)))
	runner := &nativeLifecycleRunner{scopePresent: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	d.opt.NativeOpenWrt = true
	d.opt.Firewall.IPTables = filepath.Join(t.TempDir(), "no-iptables")
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	d.shutdown()
	if err != nil || blocked == nil || runner.nftChecks != 0 || !runner.scopePresent || runner.scopeWrites != 0 || runner.nftCommits != 0 {
		t.Fatalf("native startup touched or ignored a foreign scope: blocked=%t err=%v checks=%d commits=%d scope=%t scope writes=%d",
			blocked != nil, err, runner.nftChecks, runner.nftCommits, runner.scopePresent, runner.scopeWrites)
	}
}

func TestScopedBackendTransitionRequiresSeparateApply(t *testing.T) {
	for _, toNative := range []bool{false, true} {
		name := "native_to_scoped"
		if toNative {
			name = "scoped_to_native"
		}
		t.Run(name, func(t *testing.T) {
			runner := &nativeLifecycleRunner{}
			d := newMemoryDaemon(t, "", runner)
			legacy := scopeRecoveryConfig(t, freeTCPPort(t))
			legacy.Intercept.Mode = model.InterceptTProxy
			native := quietConfig(t)
			native.Firewall.Backend = model.FirewallBackendNFTables
			native.DNS.Listen = "127.0.0.1:" + strconv.Itoa(int(freeTCPPort(t)))
			d.cfg = native
			d.plan = netfilter.Plan{Backend: model.FirewallBackendNFTables, Mode: model.InterceptRedirect}
			next, want := legacy, "apply the iptables backend before enabling openwrt_scope"
			if toNative {
				d.cfg = legacy
				d.plan = netfilter.Plan{Backend: model.FirewallBackendIPTables, Mode: legacy.Intercept.Mode}
				d.installedScope.OpenWrtScope = &netfilter.OpenWrtScopePlan{Ingress: legacy.OpenWrtScope.Ingress}
				d.scopeMayExist, runner.scopePresent = true, true
				next, want = native, "disable openwrt_scope before switching to nftables"
			}
			before := d.cfg.Firewall.EffectiveBackend()
			if err := d.Apply(t.Context(), next); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("combined backend and scope change returned %v, want %q", err, want)
			}
			if runner.nftChecks != 0 || runner.nftCommits != 0 || runner.scopeWrites != 0 || runner.applyCalls != 0 ||
				d.Config().Firewall.EffectiveBackend() != before {
				t.Fatal("rejected transition disturbed the running backend")
			}
		})
	}
}

func TestNativeWatchdogDoesNotChangeUninspectableFirewall(t *testing.T) {
	d, _ := eventDaemon(t, time.Hour)
	runner := &nativeLifecycleRunner{malformed: true}
	d.opt.Firewall.Run = runner
	d.cfg.Firewall.Backend = model.FirewallBackendNFTables
	d.plan = netfilter.Plan{Backend: model.FirewallBackendNFTables, Mode: model.InterceptRedirect,
		Interfaces: d.cfg.LAN.IngressInterfaces(), DNSPort: 15353, TCPPort: 15080}
	d.runCtx = t.Context()

	for range 2 {
		d.NotifyFW4Change()
		d.checkFirewallEvent(t.Context(), <-d.firewallWake)
	}
	got := d.FirewallStatus(t.Context())
	if !got.ProcessRunning || got.State != "unknown" || got.TablePresent != nil || got.LastError == nil || *got.LastError != "inspect_unsupported" {
		t.Fatalf("uninspectable firewall: %+v", got)
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), "synthetic-private-nft-output") {
		t.Fatalf("status contains raw tool output: %s (%v)", raw, err)
	}
	if runner.nftChecks != 0 || runner.nftCommits != 0 {
		t.Fatalf("reattempted install without evidence of drift: checks=%d commits=%d", runner.nftChecks, runner.nftCommits)
	}
	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if len(entries) != 1 || entries[0].Firewall == nil || entries[0].Firewall.Outcome != "inspect_unsupported" ||
		strings.Contains(entries[0].Details, "synthetic-private-nft-output") {
		t.Fatalf("unsupported output was not audited once without raw output: %+v", entries)
	}

	runner.malformed = false
	got = d.FirewallStatus(t.Context())
	if got.State != "incomplete" || got.TablePresent == nil || *got.TablePresent {
		t.Fatalf("confirmed missing table: %+v", got)
	}
}

func nativeFW4Daemon(t *testing.T) (*Daemon, *nativeLifecycleRunner) {
	t.Helper()
	d, _ := eventDaemon(t, time.Hour)
	runner := &nativeLifecycleRunner{}
	d.opt.Firewall.Run = runner
	d.cfg.LAN.Interface = "br-lan"
	d.cfg.Intercept.Mode = model.InterceptRedirect
	d.cfg.Firewall.Backend = model.FirewallBackendNFTables
	d.plan = netfilter.Plan{Backend: model.FirewallBackendNFTables, Mode: model.InterceptRedirect,
		Interfaces: []string{"br-lan"}, DNSPort: 1053, TCPPort: 19080}
	d.runCtx = t.Context()
	t.Cleanup(d.shutdown)
	return d, runner
}

func TestNativeFW4EventsRestoreOnceAndShutdownRemovesOwnedTable(t *testing.T) {
	d, runner := nativeFW4Daemon(t)

	notifyAndCheckFW4(t, d)
	installed := d.FirewallStatus(t.Context()).Generation
	if installed == nil {
		t.Fatal("first restoration did not publish a firewall generation")
	}
	notifyAndCheckFW4(t, d)
	got := d.FirewallStatus(t.Context())
	if got.State != "active" || got.Generation == nil || got.TablePresent == nil || !*got.TablePresent ||
		got.LastReconcile == nil || got.LastError != nil || got.TProxyRoute != nil ||
		!got.Hooks["dns"] || !got.Hooks["tcp_redirect"] || !got.Hooks["quic_guard"] {
		t.Fatalf("recovered firewall status: %+v", got)
	}
	if *got.Generation != *installed {
		t.Errorf("healthy event changed the firewall generation: got %q, want %q", *got.Generation, *installed)
	}
	if runner.nftChecks != 1 || runner.nftCommits != 1 || d.restored != 1 {
		t.Fatalf("repeated event replaced healthy hooks: checks=%d commits=%d restorations=%d", runner.nftChecks, runner.nftCommits, d.restored)
	}
	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if len(entries) != 1 || entries[0].Firewall == nil || entries[0].Firewall.Trigger != "fw4_event" ||
		entries[0].Firewall.DurationMS == nil || entries[0].Firewall.Outcome != "restored" {
		t.Fatalf("missing fw4 repair evidence: %+v", entries)
	}

	d.shutdown()
	got = d.FirewallStatus(t.Context())
	if got.ProcessRunning || got.State != "inactive" || got.TablePresent == nil || *got.TablePresent || runner.nftCommits != 2 || runner.installed {
		t.Fatalf("native table left behind at shutdown: status=%+v commits=%d installed=%t", got, runner.nftCommits, runner.installed)
	}
}

func TestNativeFirewallInspectionClearsPreviousError(t *testing.T) {
	for _, trigger := range []string{"fw4_event", "watchdog"} {
		t.Run(trigger, func(t *testing.T) {
			ctx := t.Context()
			d, runner := nativeFW4Daemon(t)
			notifyAndCheckFW4(t, d)
			installed := d.FirewallStatus(ctx).Generation
			if installed == nil || runner.nftCommits != 1 {
				t.Fatalf("fixture did not install the firewall: generation=%v, commits=%d", installed, runner.nftCommits)
			}

			runner.malformed = true
			notifyAndCheckFW4(t, d)
			if got := d.FirewallStatus(ctx); got.LastError == nil || *got.LastError != "inspect_unsupported" {
				t.Fatalf("inspection failure was not recorded: %+v", got)
			}
			runner.malformed = false
			if trigger == "watchdog" {
				d.watch(ctx)
			} else {
				notifyAndCheckFW4(t, d)
			}
			got := d.FirewallStatus(ctx)
			if got.State != "active" || got.LastError != nil {
				t.Errorf("healthy inspection did not clear the error: state=%s errorPresent=%t", got.State, got.LastError != nil)
			}
			if got.Generation == nil || *got.Generation != *installed || runner.nftCommits != 1 {
				t.Errorf("healthy inspection should not reinstall or change generation: generation=%v, commits=%d", got.Generation, runner.nftCommits)
			}
		})
	}
}

func TestNativeWatchdogRecordsLocalTimeoutButIgnoresParentCancellation(t *testing.T) {
	for _, stage := range []string{"check", "apply", "shutdown"} {
		t.Run(stage, func(t *testing.T) {
			d, _ := eventDaemon(t, time.Hour)
			runner := &nativeLifecycleRunner{waitForCheck: stage != "apply", waitForApply: stage == "apply"}
			d.opt.Firewall.Run = runner
			d.cfg.Firewall.Backend = model.FirewallBackendNFTables
			d.plan = netfilter.Plan{Backend: model.FirewallBackendNFTables, Mode: model.InterceptRedirect,
				Interfaces: d.cfg.LAN.IngressInterfaces(), DNSPort: 1053, TCPPort: 19080}
			cause := errNFTReconcileTimeout
			if stage == "shutdown" {
				cause = context.Canceled
			}
			ctx, cancel := context.WithTimeoutCause(t.Context(), 30*time.Millisecond, cause)
			defer cancel()
			d.checkFirewallEvent(ctx, "fw4_event")
			runner.waitForCheck = false
			entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
			if stage == "shutdown" {
				if len(entries) != 0 || d.FirewallStatus(t.Context()).LastError != nil {
					t.Fatalf("parent cancellation reported a repair failure: %+v", entries)
				}
				return
			}
			if got := d.FirewallStatus(t.Context()); got.LastError == nil || *got.LastError != "timeout" {
				t.Fatalf("local timeout missing from status: %+v", got)
			}
			if len(entries) != 1 || entries[0].Firewall == nil ||
				entries[0].Firewall.Outcome != "timeout" || entries[0].Firewall.DurationMS == nil {
				t.Fatalf("local timeout missing from audit: %+v", entries)
			}
			if (runner.nftCommits == 1) != (stage == "apply") {
				t.Fatalf("unexpected commit attempts for %s: %d", stage, runner.nftCommits)
			}
		})
	}
}

func TestPartialTProxyRouteReleaseIsRetriedBeforeReacquire(t *testing.T) {
	d, _ := eventDaemon(t, time.Hour)
	d.cfg.Intercept.Mode = model.InterceptTProxy
	d.plan = netfilter.Plan{Backend: model.FirewallBackendNFTables, Mode: model.InterceptTProxy, FWMark: 0x2000}
	d.cfg.Intercept.FWMark = 0x2000
	want := netfilter.TProxyRoute{Mark: 0x2000, Table: d.cfg.Intercept.RouteTable}
	hasRule, hasRoute := true, true
	failure := errors.New("synthetic route deletion failed after rule deletion")
	releaseCalls := 0
	d.route, d.routeRelease = want, func() error {
		releaseCalls++
		hasRule = false
		if releaseCalls == 1 {
			return failure
		}
		hasRoute = false
		return nil
	}
	d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
		return route == want && hasRule && hasRoute, nil
	}
	d.acquireTProxyRoute = func(route netfilter.TProxyRoute) (func() error, error) {
		if route != want || hasRoute || hasRule {
			t.Fatalf("acquired route before old lease was released: %+v, rule=%t route=%t", route, hasRule, hasRoute)
		}
		hasRoute, hasRule = true, true
		return func() error {
			hasRoute, hasRule = false, false
			return nil
		}, nil
	}
	if err := d.removeRouteLocked(); !errors.Is(err, failure) {
		t.Fatalf("partial route release returned %v", err)
	}
	if err := d.ensureTProxyRouteLocked(); err != nil || !d.nativeRouteHealthyLocked() || releaseCalls != 2 {
		t.Fatalf("rollback could not restore routing: rule=%t route=%t old releases=%d err=%v",
			hasRule, hasRoute, releaseCalls, err)
	}
	if err := d.removeRouteLocked(); err != nil || hasRule || hasRoute || releaseCalls != 2 {
		t.Fatalf("reacquired lease cleanup failed: rule=%t route=%t old releases=%d err=%v",
			hasRule, hasRoute, releaseCalls, err)
	}
}

// NFTables JSON for a LAN with DNS interception but no participating application clients.
const nftLifecycleInstalled = `{"nftables":[
  {"metainfo":{"version":"1.0.6","json_schema_version":1}},
  {"table":{"family":"ip","name":"keenproxy","handle":42}},
  {"chain":{"family":"ip","table":"keenproxy","name":"dns","type":"nat","hook":"prerouting","prio":-99,"policy":"accept","handle":1}},
  {"chain":{"family":"ip","table":"keenproxy","name":"tcp_redirect","type":"nat","hook":"prerouting","prio":-98,"policy":"accept","handle":8}},
  {"chain":{"family":"ip","table":"keenproxy","name":"quic_guard","type":"filter","hook":"forward","prio":-5,"policy":"accept","handle":9}},
  {"rule":{"family":"ip","table":"keenproxy","chain":"dns","handle":2,"expr":[{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"reply"}},{"return":null}]}},
  {"rule":{"family":"ip","table":"keenproxy","chain":"dns","handle":3,"expr":[{"match":{"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"}},{"return":null}]}},
  {"rule":{"family":"ip","table":"keenproxy","chain":"dns","handle":5,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-lan"}},{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},{"redirect":{"port":1053}}]}}
]}`
