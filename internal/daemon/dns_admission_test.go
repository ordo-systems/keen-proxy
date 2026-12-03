package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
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
				if d.dns == nil {
					t.Error("DNS listener absent")
					return
				}
				for _, network := range []string{"udp", "tcp"} {
					c := &dns.Client{Net: network, Timeout: time.Second}
					r, _, err := c.Exchange(new(dns.Msg).SetQuestion("use-application-dns.net.", dns.TypeAAAA), d.dns.Addr())
					if err != nil || r.Rcode != code || len(r.Answer) != 0 {
						t.Errorf("%s: wanted empty %s, got %v (%v)", network, dns.RcodeToString[code], r, err)
					}
				}
			}
			runner.beforeRestore = func() { assertDNS(dns.RcodeServerFailure) }
			d.mu.Lock()
			blocked, err := d.startLocked(d.runCtx, d.applyLocked)
			d.mu.Unlock()
			if err != nil || blocked != nil {
				t.Fatalf("startup blocked=%t error=%v", blocked != nil, err)
			}
			assertDNS(dns.RcodeNameError)
			if tc.failure {
				runner.applyErr, runner.applyErrAt = errors.New("synthetic firewall failure"), tc.failAt
			}
			next := d.Config()
			next.DNS.FirefoxCanary = false
			ruleSetDir := d.opt.RuleSetDir
			if tc.failRollbackCompile {
				badDir := filepath.Join(t.TempDir(), "not-a-directory")
				if err := os.WriteFile(badDir, nil, 0600); err != nil {
					t.Fatal(err)
				}
				runner.beforeRestore = func() {
					assertDNS(dns.RcodeServerFailure)
					if runner.applyCalls == 1 {
						d.opt.RuleSetDir = badDir
					}
				}
			}
			if err := d.Apply(t.Context(), next); (err != nil) != tc.failure {
				t.Fatalf("Apply returned %v", err)
			}
			d.opt.RuleSetDir = ruleSetDir
			if runner.applyCalls != tc.wantAttempts {
				t.Fatalf("restore attempts: got %d want %d", runner.applyCalls, tc.wantAttempts)
			}
			if tc.failRollbackCompile {
				if d.dns != nil {
					t.Fatal("failed dependency publication left draft DNS listening")
				}
				// Full rollback retry now gets the previous sockets up but fails
				// at firewall installation. Firewall-only recovery must reopen DNS.
				runner.applyErrAt = 3
				d.watch(t.Context())
				assertDNS(dns.RcodeServerFailure)
				runner.applyErr = nil
				d.checkFirewallEvent(t.Context(), "netfilter_hook")
				if runner.applyCalls != 4 {
					t.Fatalf("restore attempts: got %d want 4", runner.applyCalls)
				}
				assertDNS(dns.RcodeNameError)
				return
			} else {
				assertDNS(tc.wantCode)
			}
			if tc.wantCode == dns.RcodeServerFailure {
				runner.applyErr = nil
				// Reapply the saved policy, not the draft. A failed rollback may
				// already have assigned cfg without restoring the actual listener.
				if err := d.Apply(t.Context(), cfg); err != nil {
					t.Fatal(err)
				}
				assertDNS(dns.RcodeNameError)
			}
		})
	}
}
