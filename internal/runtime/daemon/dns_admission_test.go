package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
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
