package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type dnsApplyRunner struct {
	watchdogRunner
	beforeRestore func()
}

func (r *dnsApplyRunner) Run(ctx context.Context, input, name string, args ...string) error {
	if name == "iptables-restore" && r.beforeRestore != nil {
		r.beforeRestore()
	}
	return r.watchdogRunner.Run(ctx, input, name, args...)
}

func TestApplyAdmitsDNSOnlyAfterReadyFirewall(t *testing.T) {
	for _, tc := range []struct {
		name                string
		failAt              int
		failure             bool
		failRollbackCompile bool
		wantCode            int
		wantAttempts        int
	}{
		{"commit", 0, false, false, dns.RcodeSuccess, 2},
		{"rollback", 2, true, false, dns.RcodeNameError, 3},
		{"failed rollback", 0, true, false, dns.RcodeServerFailure, 3},
		{"rollback fails before restoring DNS", 2, true, true, dns.RcodeServerFailure, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			cfg := quietConfig(t)
			cfg.DNS.FirefoxCanary = true
			runner := &dnsApplyRunner{watchdogRunner: watchdogRunner{missing: true}}
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
			d.runCtx = t.Context()
			t.Cleanup(d.shutdown)
			assertDNS := func(code int) {
				t.Helper()
				if !assert.NotNil(t, d.dns, "DNS listener absent") {
					return
				}
				for _, network := range []string{"udp", "tcp"} {
					c := &dns.Client{Net: network, Timeout: time.Second}
					r, _, err := c.Exchange(new(dns.Msg).SetQuestion("use-application-dns.net.", dns.TypeAAAA), d.dns.Addr())
					if assert.NoError(t, err, "%s: wanted empty %s", network, dns.RcodeToString[code]) {
						assert.Equal(t, code, r.Rcode, "%s: wanted empty %s, got %v", network, dns.RcodeToString[code], r)
						assert.Empty(t, r.Answer, "%s: wanted empty %s, got %v", network, dns.RcodeToString[code], r)
					}
				}
			}
			runner.beforeRestore = func() { assertDNS(dns.RcodeServerFailure) }
			d.mu.Lock()
			blocked, err := d.startLocked(d.runCtx, d.applyLocked)
			d.mu.Unlock()
			require.NoError(t, err, "startup error")
			require.Nil(t, blocked, "startup blocked")
			assertDNS(dns.RcodeNameError)
			if tc.failure {
				runner.applyErr, runner.applyErrAt = errors.New("synthetic firewall failure"), tc.failAt
			}
			next := d.Config()
			next.DNS.FirefoxCanary = false
			ruleSetDir := d.opt.RuleSetDir
			if tc.failRollbackCompile {
				badDir := filepath.Join(t.TempDir(), "not-a-directory")
				require.NoError(t, os.WriteFile(badDir, nil, 0600))
				runner.beforeRestore = func() {
					assertDNS(dns.RcodeServerFailure)
					if runner.applyCalls == 1 {
						d.opt.RuleSetDir = badDir
					}
				}
			}
			err = d.Apply(t.Context(), next)
			if tc.failure {
				require.Error(t, err, "Apply")
			} else {
				require.NoError(t, err, "Apply")
			}
			d.opt.RuleSetDir = ruleSetDir
			require.Equal(t, tc.wantAttempts, runner.applyCalls, "restore attempts")
			if tc.failRollbackCompile {
				require.Nil(t, d.dns, "failed dependency publication left draft DNS listening")
				// Full rollback retry now gets the previous sockets up but fails
				// at firewall installation. Firewall-only recovery must reopen DNS.
				runner.applyErrAt = 3
				d.watch(t.Context())
				assertDNS(dns.RcodeServerFailure)
				runner.applyErr = nil
				d.checkFirewallEvent(t.Context(), "netfilter_hook")
				require.Equal(t, 4, runner.applyCalls, "restore attempts")
				assertDNS(dns.RcodeNameError)
				return
			} else {
				assertDNS(tc.wantCode)
			}
			if tc.wantCode == dns.RcodeServerFailure {
				runner.applyErr = nil
				// Reapply the saved policy, not the draft. A failed rollback may
				// already have assigned cfg without restoring the actual listener.
				require.NoError(t, d.Apply(t.Context(), cfg))
				assertDNS(dns.RcodeNameError)
			}
		})
	}
}

func TestWatchdogDeferredRollbackPostCommitRouteCleanupFailureResumesDNSAndRetries(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.Firewall.Backend = model.FirewallBackendNFTables
	cfg.Intercept.Mode = model.InterceptRedirect
	cfg.Intercept.FWMark = 0x2000
	cfg.Intercept.RouteTable = 101
	cfg.DNS.Listen = fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	cfg.DNS.FirefoxCanary = true

	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	d.runCtx = t.Context()
	t.Cleanup(d.shutdown)

	nftInstalled := false
	d.opt.Firewall = &netfilter.Firewall{
		Run: firewallPlanRunner{
			run: func(_ context.Context, input, name string, args ...string) error {
				if name == "nft" && len(args) == 2 && args[0] == "-f" && args[1] == "-" {
					nftInstalled = true
				}
				return nil
			},
			capture: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "nft" && len(args) == 3 && args[0] == "-j" && args[1] == "-a" && args[2] == "list" {
					return []byte(`{"nftables":[]}`), nil
				}
				if name == "nft" && len(args) == 4 && args[0] == "-j" && args[1] == "-a" && args[2] == "list" && args[3] == "tables" {
					if !nftInstalled {
						return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}}]}`), nil
					}
					return []byte(`{"nftables":[{"table":{"family":"inet","name":"fw4","handle":1}},{"table":{"family":"ip","name":"keenproxy","handle":42,"comment":"keenproxy-managed-v1"}}]}`), nil
				}
				if name == "nft" && len(args) == 6 && args[0] == "-j" && args[1] == "-a" && args[2] == "-s" && args[3] == "list" && args[4] == "table" && args[5] == "ip" {
					return []byte(nftLifecycleInstalled), nil
				}
				if name == "nft" && len(args) == 7 && args[0] == "-j" && args[1] == "-a" && args[2] == "-s" && args[3] == "list" && args[4] == "table" && args[5] == "ip" && args[6] == "keenproxy" {
					hooks := strings.Replace(nftLifecycleInstalled, `"right":"br-lan"`, `"right":"br0"`, 1)
					if d.dns != nil {
						if addr, err := netip.ParseAddrPort(d.dns.Addr()); err == nil {
							hooks = strings.Replace(hooks, `"port":1053`, fmt.Sprintf(`"port":%d`, addr.Port()), 1)
						}
					}
					return []byte(hooks), nil
				}
				return nil, fmt.Errorf("unexpected nft capture %s %v", name, args)
			},
		},
	}

	topoBr0 := topology.Topology{
		Ingress: topology.IngressSelection{Interfaces: []string{"br0"}},
	}
	d.readTopology = func(*model.Config) (topology.Topology, error) { return topoBr0, nil }

	assertDNS := func(code int) {
		t.Helper()
		require.NotNil(t, d.dns, "DNS listener absent")
		c := &dns.Client{Net: "udp", Timeout: time.Second}
		r, _, err := c.Exchange(new(dns.Msg).SetQuestion("use-application-dns.net.", dns.TypeAAAA), d.dns.Addr())
		require.NoError(t, err)
		require.Equal(t, code, r.Rcode, "unexpected DNS rcode: %v", r)
	}

	d.mu.Lock()
	blocked, err := d.startLocked(d.runCtx, d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err)
	require.Nil(t, blocked)
	assertDNS(dns.RcodeNameError)

	// Simulate a deferred rollback after a failed TPROXY Apply left an active
	// TPROXY route lease while DNS admission is suspended.
	failRelease := true
	released := false
	d.mu.Lock()
	d.plan.Mode = model.InterceptTProxy
	d.plan.Interfaces = []string{"br0", "br1"}
	d.route = netfilter.TProxyRoute{Mark: 0x2000, Table: 101, Interfaces: []string{"br0", "br1"}}
	d.routeLease = &netfilter.TProxyRouteLease{}
	d.routeRelease = func() error {
		if failRelease {
			return errors.New("transient netlink route release failure")
		}
		released = true
		return nil
	}
	d.dnsAdmission.Suspend()
	d.apply.setRollbackLocked(cfg, []string{"br0"})
	d.mu.Unlock()

	assertDNS(dns.RcodeServerFailure)

	// Watchdog tick 1: deferred rollback restores cfg and installs the
	// replacement firewall, then post-commit route release fails. DNS
	// admission must resume immediately (not stay stuck in SERVFAIL).
	d.watch(t.Context())
	d.mu.Lock()
	rollbackPending := d.apply.rollbackPendingLocked()
	ingressInstalled := d.ingressInstalled
	routeReleasePending := d.routeReleasePending
	d.mu.Unlock()
	require.Nil(t, rollbackPending, "rollback should be cleared after firewall install")
	require.True(t, ingressInstalled, "restored firewall should be installed")
	require.True(t, routeReleasePending, "failed post-commit route release should stay pending for watchdog retry")
	assertDNS(dns.RcodeNameError)
	require.False(t, released)

	// Watchdog tick 2: transient netlink error clears; watchdog must retry
	// and release the lingering TPROXY policy route lease.
	failRelease = false
	d.watch(t.Context())
	require.True(t, released, "watchdog did not retry failed post-commit route release")
	d.mu.Lock()
	routeReleaseNil := d.routeRelease == nil
	routeReleasePending = d.routeReleasePending
	d.mu.Unlock()
	require.True(t, routeReleaseNil)
	require.False(t, routeReleasePending)
	assertDNS(dns.RcodeNameError)
}
