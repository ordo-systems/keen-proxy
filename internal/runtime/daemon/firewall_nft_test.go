package daemon

import (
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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			require.NoError(t, err)
			runner := &nativeLifecycleRunner{dnsPort: port, legacyProbe: filepath.Join(t.TempDir(), "iptables")}
			d := newMemoryDaemon(t, path, runner)
			d.opt.Firewall.IPTables = runner.legacyProbe
			d.runCtx = ctx
			t.Cleanup(d.shutdown)
			d.mu.Lock()
			blocked, err := d.startLocked(ctx, d.applyLocked)
			d.mu.Unlock()
			before := d.FirewallStatus(ctx)
			require.NoError(t, err, "start native: blocked=%t status=%+v", blocked != nil, before)
			require.Nil(t, blocked, "start native: status=%+v", before)
			require.Equal(t, "active", before.State, "start native: status=%+v", before)
			require.NotNil(t, before.Generation, "start native: status=%+v", before)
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
			require.ErrorIs(t, err, failure, "reverse migration error")
			got := d.FirewallStatus(ctx)
			require.True(t, runner.installed, "rejected migration disturbed native runtime: commits=%d releases=%d status=%+v", runner.nftCommits, releases, got)
			require.Equal(t, 1, runner.nftCommits, "rejected migration disturbed native runtime: status=%+v", got)
			require.Equal(t, before.State, got.State, "rejected migration disturbed native runtime: status=%+v", got)
			require.Equal(t, "nftables", got.Backend, "rejected migration disturbed native runtime: status=%+v", got)
			require.NotNil(t, got.Generation, "rejected migration disturbed native runtime: status=%+v", got)
			require.Equal(t, *before.Generation, *got.Generation, "rejected migration disturbed native runtime: status=%+v", got)
			require.True(t, d.eng.Generation() == core, "rejected migration disturbed native runtime")
			require.Equal(t, dns, d.Status(ctx).DNS, "rejected migration disturbed native runtime")
			require.Zero(t, releases, "rejected migration released route lease")
			require.Equal(t, next.Revision, d.Config().Revision, "rejected migration disturbed config revision")
			wantChecks := 1
			if tc.missing {
				wantChecks = 0
			}
			require.Equal(t, wantChecks, runner.legacyChecks, "unexpected iptables-restore dry-check count")
			raw, err := os.ReadFile(path)
			require.NoError(t, err, "rejected migration changed saved configuration")
			require.Equal(t, saved, raw, "rejected migration changed saved configuration")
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
	got := d.FirewallStatus(ctx)
	require.NoError(t, err, "native startup without eligible interface: status=%+v blocked=%t", got, blocked != nil)
	require.Nil(t, blocked, "native startup without eligible interface: status=%+v", got)
	require.Equal(t, "incomplete", got.State, "native startup without eligible interface: status=%+v", got)
	require.NotNil(t, got.TablePresent, "native startup without eligible interface: status=%+v", got)
	require.True(t, *got.TablePresent, "native startup without eligible interface: status=%+v", got)
	require.False(t, d.Status(ctx).Firewall, "native startup without eligible interface: status=%+v", got)
	eligible = []string{"br-lan"}
	d.watch(ctx)
	got = d.FirewallStatus(ctx)
	require.Equal(t, "active", got.State, "native firewall did not adopt the newly eligible ingress: status=%+v commits=%d", got, runner.nftCommits)
	require.True(t, got.Hooks["dns"], "native firewall did not adopt the newly eligible ingress: status=%+v commits=%d", got, runner.nftCommits)
	require.True(t, d.Status(ctx).Firewall, "native firewall did not adopt the newly eligible ingress: status=%+v commits=%d", got, runner.nftCommits)
	require.Equal(t, 2, runner.nftCommits, "native firewall did not adopt the newly eligible ingress: status=%+v", got)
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
			require.NoError(t, d.Apply(ctx, cfg))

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
			err := d.Apply(ctx, draft)
			require.ErrorIs(t, err, commitFailure, "Apply should return the original commit error")
			require.ErrorAs(t, err, &rollback, "Apply should return the failed rollback error")
			require.Equal(t, tc.detachFails, rollback.detachFailed, "rollback: unsafe old table installed=%t", runner.installed)
			require.Equal(t, !tc.provider || tc.detachFails, runner.installed, "rollback: detach failed=%t", rollback.detachFailed)
			require.Equal(t, cfg.DNS.FirefoxCanary, d.Config().DNS.FirefoxCanary, "draft config became active")
			if !tc.provider {
				require.Equal(t, 3, runner.nftCommits, "safe same-backend rollback removed the previous table")
				runner.commitErr = nil
				return
			}
			if tc.detachFails {
				d.checkFirewallEvent(ctx, "fw4_event")
				require.True(t, runner.installed, "retry bypassed the failed detach: attempts=%d", runner.nftCommits)
				require.Equal(t, 5, runner.nftCommits, "retry bypassed the failed detach")
			}
			runner.commitErr = nil
			d.watch(ctx)
			_, applied, ok, _ := d.AppliedIngress()
			require.True(t, runner.installed, "watchdog restored a stale ingress: ingress=%+v known=%t", applied, ok)
			require.True(t, ok, "watchdog restored a stale ingress: ingress=%+v", applied)
			require.Empty(t, applied.Interfaces, "watchdog restored a stale ingress: ingress=%+v", applied)
			require.NotContains(t, runner.lastNFTBatch, "th dport 53 redirect to :", "watchdog restored a stale ingress")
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
	require.Nil(t, blocked, "legacy fw4 startup needed native JSON support: status=%+v applies=%d", got, runner.applyCalls)
	require.NoError(t, err, "legacy fw4 startup needed native JSON support: status=%+v applies=%d", got, runner.applyCalls)
	require.Equal(t, "iptables", got.Backend, "legacy fw4 startup needed native JSON support: status=%+v", got)
	require.Equal(t, "active", got.State, "legacy fw4 startup needed native JSON support: status=%+v", got)
	require.Equal(t, 1, runner.applyCalls, "legacy fw4 startup needed native JSON support: status=%+v", got)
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
			require.NoError(t, err)
			runner := &nativeLifecycleRunner{watchdogRunner: watchdogRunner{missing: true}}
			d := newMemoryDaemon(t, path, runner)
			d.runCtx = ctx
			t.Cleanup(d.shutdown)
			d.mu.Lock()
			blocked, err := d.startLocked(ctx, d.applyLocked)
			d.mu.Unlock()
			require.NoError(t, err, "start legacy: blocked=%t", blocked != nil)
			require.Nil(t, blocked, "start legacy")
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
					assert.True(t, runner.missing, "attempted native install while the legacy jump was still attached")
				}
			}
			next := d.Config()
			next.Firewall.Backend = model.FirewallBackendNFTables
			// Pin the legacy listener's original port-zero address to a fixed
			// port; the legacy listener holds the port until Apply closes it.
			runner.dnsPort = netip.MustParseAddrPort(dns).Port()
			next.DNS.Listen = dns
			err = d.Apply(ctx, next)
			switch stage {
			case "foreign_scope":
				require.ErrorContains(t, err, "keenproxy_scope", "migration did not safely reject the foreign scope")
				require.True(t, runner.scopePresent, "migration did not safely reject the foreign scope")
				require.Zero(t, runner.scopeWrites, "migration did not safely reject the foreign scope")
			case "compatibility_jump":
				require.ErrorContains(t, err, "KEENPROXY_TCP", "migration did not safely reject reachable nft compatibility jump")
				require.Zero(t, runner.nftCommits, "migration did not safely reject reachable nft compatibility jump")
				require.Zero(t, runner.scopeWrites, "migration did not safely reject reachable nft compatibility jump")
				require.True(t, runner.legacyJumps, "migration did not safely reject reachable nft compatibility jump")
			default:
				require.ErrorIs(t, err, failure, "native migration error")
			}
			require.Equal(t, cfg.DNS.Listen, d.Config().DNS.Listen, "failed migration did not restore legacy DNS listener: status=%q", d.Status(ctx).DNS)
			require.NotEmpty(t, d.Status(ctx).DNS, "failed migration did not restore legacy DNS listener")
			got := d.FirewallStatus(ctx)
			require.Equal(t, "active", got.State, "legacy firewall not restored: %+v, legacy jump missing=%t", got, runner.missing)
			require.Equal(t, "iptables", got.Backend, "legacy firewall not restored: %+v, legacy jump missing=%t", got, runner.missing)
			require.False(t, runner.missing, "legacy firewall not restored: %+v", got)
			require.Equal(t, "iptables", d.Config().Firewall.EffectiveBackend(), "legacy firewall not restored: %+v", got)
			switch stage {
			case "foreign_scope", "preflight":
				wantChecks := 0
				if stage == "preflight" {
					wantChecks = 1
				}
				require.Equal(t, wantChecks, runner.nftChecks, "preflight rejection disturbed active legacy dependencies")
				require.Zero(t, runner.nftCommits, "preflight rejection disturbed active legacy dependencies")
				require.Equal(t, 1, runner.applyCalls, "preflight rejection disturbed active legacy dependencies")
				require.True(t, d.eng.Generation() == core, "preflight rejection disturbed active legacy dependencies")
				require.Same(t, listener, d.dns, "preflight rejection disturbed active legacy dependencies")
				require.Equal(t, dns, d.Status(ctx).DNS, "preflight rejection disturbed active legacy dependencies")
				require.Equal(t, *before.Generation, *got.Generation, "preflight rejection disturbed active legacy dependencies")
			case "commit":
				require.Equal(t, 1, runner.nftCommits, "expected one failed native commit then one legacy restore, got legacy=%d", runner.applyCalls)
				require.Equal(t, 2, runner.applyCalls, "expected one failed native commit then one legacy restore, got nft=%d", runner.nftCommits)
			}
			raw, err := os.ReadFile(path)
			require.NoError(t, err, "failed migration changed saved configuration")
			require.Equal(t, saved, raw, "failed migration changed saved configuration")
		})
	}
}

// The executable is only used for LookPath; the runner models its own xtables namespace.
func availableIPTablesLegacy(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "iptables-legacy")
	require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o700))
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
				require.ErrorContains(t, err, "KEENPROXY_TCP", "legacy compatibility jump did not block native install")
				require.Zero(t, runner.nftCommits, "legacy compatibility jump did not block native install")
				require.Zero(t, runner.scopeWrites, "legacy compatibility jump did not block native install")
				require.True(t, runner.legacyJumps, "legacy compatibility jump did not block native install")
			} else {
				require.NoError(t, err, "clean native-only startup: blocked=%t commits=%d scope writes=%d", blocked != nil, runner.nftCommits, runner.scopeWrites)
				require.Nil(t, blocked, "clean native-only startup")
				require.Equal(t, "active", d.FirewallStatus(t.Context()).State, "clean native-only startup")
				require.Equal(t, 1, runner.nftCommits, "clean native-only startup")
				require.Zero(t, runner.scopeWrites, "clean native-only startup")
				// A foreign scope may appear later. Shutdown must only remove
				// the table this backend installed.
				runner.scopePresent = true
				d.shutdown()
				require.False(t, runner.installed, "shutdown did not preserve the foreign scope")
				require.True(t, runner.scopePresent, "shutdown did not preserve the foreign scope")
				require.Zero(t, runner.scopeWrites, "shutdown did not preserve the foreign scope")
				require.Equal(t, 2, runner.nftCommits, "shutdown did not preserve the foreign scope")
			}
			require.Zero(t, runner.applyCalls, "native startup installed iptables rules")
			require.Equal(t, tc.legacy, runner.missing, "legacy detach occurred vs executable available")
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
		assert.Fail(t, "native startup attempted firmware module autoload")
		return false, nil
	}
	require.NoError(t, os.WriteFile(path+".autoload-tproxy", nil, 0o600))
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		assert.Fail(t, "native startup attempted iptables TPROXY probe")
		return kmods.TProxyReadiness{}
	}
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "expected management-only startup after failed native check")
	require.NotNil(t, blocked, "expected management-only startup after failed native check")
	require.Equal(t, 1, runner.nftChecks, "expected management-only startup after failed native check")
	require.Zero(t, runner.nftCommits, "expected management-only startup after failed native check")
	require.Zero(t, runner.applyCalls, "expected management-only startup after failed native check")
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
			require.NoError(t, os.WriteFile(d.opt.Firewall.IPTables, []byte("#!/bin/sh\nexit 1\n"), 0o700))
			d.mu.Lock()
			blocked, err := d.startLocked(ctx, d.applyLocked)
			d.mu.Unlock()
			if failDetach {
				require.Nil(t, blocked, "failed detach did not block startup")
				require.ErrorIs(t, err, runner.detachErr, "failed detach did not block startup")
				require.False(t, runner.missing, "failed detach should leave jump present")
			} else {
				require.NoError(t, err, "residual legacy jump survived native startup")
				require.NotNil(t, blocked, "residual legacy jump survived native startup")
				require.True(t, runner.missing, "residual legacy jump survived native startup")
			}
			require.Zero(t, runner.nftCommits, "startup rejection attempted to install interception")
			require.Zero(t, runner.applyCalls, "startup rejection attempted to install interception")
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
	require.NoError(t, err, "native startup touched or ignored a foreign scope")
	require.NotNil(t, blocked, "native startup touched or ignored a foreign scope")
	require.Zero(t, runner.nftChecks, "native startup touched or ignored a foreign scope")
	require.True(t, runner.scopePresent, "native startup touched or ignored a foreign scope")
	require.Zero(t, runner.scopeWrites, "native startup touched or ignored a foreign scope")
	require.Zero(t, runner.nftCommits, "native startup touched or ignored a foreign scope")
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
			require.ErrorContains(t, d.Apply(t.Context(), next), want, "combined backend and scope change")
			require.Zero(t, runner.nftChecks, "rejected transition disturbed the running backend")
			require.Zero(t, runner.nftCommits, "rejected transition disturbed the running backend")
			require.Zero(t, runner.scopeWrites, "rejected transition disturbed the running backend")
			require.Zero(t, runner.applyCalls, "rejected transition disturbed the running backend")
			require.Equal(t, before, d.Config().Firewall.EffectiveBackend(), "rejected transition disturbed the running backend")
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
	require.True(t, got.ProcessRunning, "uninspectable firewall: %+v", got)
	require.Equal(t, "unknown", got.State, "uninspectable firewall: %+v", got)
	require.Nil(t, got.TablePresent, "uninspectable firewall: %+v", got)
	require.NotNil(t, got.LastError, "uninspectable firewall: %+v", got)
	require.Equal(t, "inspect_unsupported", *got.LastError, "uninspectable firewall: %+v", got)
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "synthetic-private-nft-output", "status contains raw tool output")
	require.Zero(t, runner.nftChecks, "reattempted install without evidence of drift")
	require.Zero(t, runner.nftCommits, "reattempted install without evidence of drift")
	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	require.Len(t, entries, 1, "unsupported output was not audited once: %+v", entries)
	require.NotNil(t, entries[0].Firewall, "unsupported output was not audited once: %+v", entries)
	require.Equal(t, "inspect_unsupported", entries[0].Firewall.Outcome, "unsupported output was not audited once: %+v", entries)
	require.NotContains(t, entries[0].Details, "synthetic-private-nft-output", "unsupported output leaked raw output")

	runner.malformed = false
	got = d.FirewallStatus(t.Context())
	require.Equal(t, "incomplete", got.State, "confirmed missing table: %+v", got)
	require.NotNil(t, got.TablePresent, "confirmed missing table: %+v", got)
	require.False(t, *got.TablePresent, "confirmed missing table: %+v", got)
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
	require.NotNil(t, installed, "first restoration did not publish a firewall generation")
	notifyAndCheckFW4(t, d)
	got := d.FirewallStatus(t.Context())
	require.Equal(t, "active", got.State, "recovered firewall status: %+v", got)
	require.NotNil(t, got.Generation, "recovered firewall status: %+v", got)
	require.NotNil(t, got.TablePresent, "recovered firewall status: %+v", got)
	require.True(t, *got.TablePresent, "recovered firewall status: %+v", got)
	require.NotNil(t, got.LastReconcile, "recovered firewall status: %+v", got)
	require.Nil(t, got.LastError, "recovered firewall status: %+v", got)
	require.Nil(t, got.TProxyRoute, "recovered firewall status: %+v", got)
	require.True(t, got.Hooks["dns"], "recovered firewall status: %+v", got)
	require.True(t, got.Hooks["tcp_redirect"], "recovered firewall status: %+v", got)
	require.True(t, got.Hooks["quic_guard"], "recovered firewall status: %+v", got)
	assert.Equal(t, *installed, *got.Generation, "healthy event changed the firewall generation")
	require.Equal(t, 1, runner.nftChecks, "repeated event replaced healthy hooks")
	require.Equal(t, 1, runner.nftCommits, "repeated event replaced healthy hooks")
	require.Equal(t, 1, d.restored, "repeated event replaced healthy hooks")
	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	require.Len(t, entries, 1, "missing fw4 repair evidence: %+v", entries)
	require.NotNil(t, entries[0].Firewall, "missing fw4 repair evidence: %+v", entries)
	require.Equal(t, "fw4_event", entries[0].Firewall.Trigger, "missing fw4 repair evidence: %+v", entries)
	require.NotNil(t, entries[0].Firewall.DurationMS, "missing fw4 repair evidence: %+v", entries)
	require.Equal(t, "restored", entries[0].Firewall.Outcome, "missing fw4 repair evidence: %+v", entries)

	d.shutdown()
	got = d.FirewallStatus(t.Context())
	require.False(t, got.ProcessRunning, "native table left behind at shutdown: status=%+v commits=%d installed=%t", got, runner.nftCommits, runner.installed)
	require.Equal(t, "inactive", got.State, "native table left behind at shutdown: status=%+v", got)
	require.NotNil(t, got.TablePresent, "native table left behind at shutdown: status=%+v", got)
	require.False(t, *got.TablePresent, "native table left behind at shutdown: status=%+v", got)
	require.Equal(t, 2, runner.nftCommits, "native table left behind at shutdown")
	require.False(t, runner.installed, "native table left behind at shutdown")
}

func TestNativeFirewallInspectionClearsPreviousError(t *testing.T) {
	for _, trigger := range []string{"fw4_event", "watchdog"} {
		t.Run(trigger, func(t *testing.T) {
			ctx := t.Context()
			d, runner := nativeFW4Daemon(t)
			notifyAndCheckFW4(t, d)
			installed := d.FirewallStatus(ctx).Generation
			require.NotNil(t, installed, "fixture did not install the firewall: commits=%d", runner.nftCommits)
			require.Equal(t, 1, runner.nftCommits, "fixture did not install the firewall")

			runner.malformed = true
			notifyAndCheckFW4(t, d)
			got := d.FirewallStatus(ctx)
			require.NotNil(t, got.LastError, "inspection failure was not recorded: %+v", got)
			require.Equal(t, "inspect_unsupported", *got.LastError, "inspection failure was not recorded: %+v", got)
			runner.malformed = false
			if trigger == "watchdog" {
				d.watch(ctx)
			} else {
				notifyAndCheckFW4(t, d)
			}
			got = d.FirewallStatus(ctx)
			assert.Equal(t, "active", got.State, "healthy inspection did not clear the error")
			assert.Nil(t, got.LastError, "healthy inspection did not clear the error")
			if assert.NotNil(t, got.Generation, "healthy inspection should not clear generation") {
				assert.Equal(t, *installed, *got.Generation, "healthy inspection should not change generation")
			}
			assert.Equal(t, 1, runner.nftCommits, "healthy inspection should not reinstall")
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
				require.Empty(t, entries, "parent cancellation reported a repair failure")
				require.Nil(t, d.FirewallStatus(t.Context()).LastError, "parent cancellation reported a repair failure")
				return
			}
			got := d.FirewallStatus(t.Context())
			require.NotNil(t, got.LastError, "local timeout missing from status: %+v", got)
			require.Equal(t, "timeout", *got.LastError, "local timeout missing from status: %+v", got)
			require.Len(t, entries, 1, "local timeout missing from audit: %+v", entries)
			require.NotNil(t, entries[0].Firewall, "local timeout missing from audit: %+v", entries)
			require.Equal(t, "timeout", entries[0].Firewall.Outcome, "local timeout missing from audit: %+v", entries)
			require.NotNil(t, entries[0].Firewall.DurationMS, "local timeout missing from audit: %+v", entries)
			require.Equal(t, stage == "apply", runner.nftCommits == 1, "unexpected commit attempts for %s: %d", stage, runner.nftCommits)
		})
	}
}

func TestPartialTProxyRouteReleaseIsRetriedBeforeReacquire(t *testing.T) {
	d, _ := eventDaemon(t, time.Hour)
	d.cfg.Intercept.Mode = model.InterceptTProxy
	d.plan = netfilter.Plan{Backend: model.FirewallBackendNFTables, Mode: model.InterceptTProxy, FWMark: 0x2000, Interfaces: d.cfg.LAN.IngressInterfaces()}
	d.cfg.Intercept.FWMark = 0x2000
	want := netfilter.TProxyRoute{Mark: 0x2000, Table: d.cfg.Intercept.RouteTable, Interfaces: d.cfg.LAN.IngressInterfaces()}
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
		return route.Equal(want) && hasRule && hasRoute, nil
	}
	d.acquireTProxyRoute = func(route netfilter.TProxyRoute) (func() error, error) {
		require.Equal(t, want, route, "acquired route before old lease was released: rule=%t route=%t", hasRule, hasRoute)
		require.False(t, hasRoute, "acquired route before old lease was released: rule=%t route=%t", hasRule, hasRoute)
		require.False(t, hasRule, "acquired route before old lease was released: rule=%t route=%t", hasRule, hasRoute)
		hasRoute, hasRule = true, true
		return func() error {
			hasRoute, hasRule = false, false
			return nil
		}, nil
	}
	require.ErrorIs(t, d.removeRouteLocked(), failure, "partial route release")
	require.NoError(t, d.ensureTProxyRouteLocked(), "rollback could not restore routing: rule=%t route=%t old releases=%d", hasRule, hasRoute, releaseCalls)
	require.True(t, d.nativeRouteHealthyLocked(), "rollback could not restore routing: rule=%t route=%t old releases=%d", hasRule, hasRoute, releaseCalls)
	require.Equal(t, 2, releaseCalls, "rollback could not restore routing: rule=%t route=%t", hasRule, hasRoute)
	require.NoError(t, d.removeRouteLocked(), "reacquired lease cleanup failed: rule=%t route=%t old releases=%d", hasRule, hasRoute, releaseCalls)
	require.False(t, hasRule, "reacquired lease cleanup failed")
	require.False(t, hasRoute, "reacquired lease cleanup failed")
	require.Equal(t, 2, releaseCalls, "reacquired lease cleanup failed")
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
