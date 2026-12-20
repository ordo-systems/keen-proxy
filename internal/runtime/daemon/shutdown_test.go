package daemon

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// shutdown adapts runtime cleanup to no-result fixture cleanup callbacks.
func (d *Daemon) shutdown() { _ = d.shutdownRuntime() }

func TestRunReportsInterceptionCleanup(t *testing.T) {
	firewallErr := errors.New("fixture-private-nft-delete")
	routeErr := errors.New("fixture-private-route-delete")
	for _, tc := range []struct {
		name                  string
		firewallErr, routeErr error
		wantResult            string
	}{
		{name: "clean", wantResult: "info"},
		{name: "firewall failure", firewallErr: firewallErr, wantResult: "error"},
		{name: "route failure", routeErr: routeErr, wantResult: "error"},
		{name: "both fail", firewallErr: firewallErr, routeErr: routeErr, wantResult: "error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			// Native nftables needs a fixed DNS port. Reserve both transports
			// before choosing the TCP interception range.
			udp, tcp := listenDNSPair(t)
			defer udp.Close()
			defer tcp.Close()
			cfg := quietConfig(t)
			cfg.Firewall.Backend = model.FirewallBackendNFTables
			cfg.LAN.Interface = "br-lan"
			cfg.DNS.Listen = tcp.Addr().String()
			runner := &nativeLifecycleRunner{dnsPort: netip.MustParseAddrPort(cfg.DNS.Listen).Port()}
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
			d.opt.Firewall.IPTables = filepath.Join(t.TempDir(), "no-iptables")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			// Release as late as possible; another bind can still win before DNS starts.
			require.NoError(t, errors.Join(udp.Close(), tcp.Close()), "release DNS port reservation")
			go func() { done <- d.Run(ctx) }()
			waitStarted(t, d, done, d.apply.memoryDefault)

			routeReleased := false
			d.mu.Lock()
			runner.commitErr = tc.firewallErr
			d.routeRelease = func() error {
				routeReleased = true
				assert.Empty(t, stopAudit(d), "stop audit written before route cleanup completed")
				return tc.routeErr
			}
			d.mu.Unlock()
			cancel()
			select {
			case err := <-done:
				if tc.wantResult == "info" {
					assert.NoError(t, err, "Run returned unexpected cleanup result")
				} else {
					assert.Error(t, err, "Run returned unexpected cleanup result")
				}
				if tc.firewallErr != nil {
					assert.ErrorIs(t, err, firewallErr)
				} else {
					assert.NotErrorIs(t, err, firewallErr)
				}
				if tc.routeErr != nil {
					assert.ErrorIs(t, err, routeErr)
				} else {
					assert.NotErrorIs(t, err, routeErr)
				}
			case <-time.After(15 * time.Second):
				require.FailNow(t, "daemon did not stop")
			}
			assert.True(t, routeReleased, "shutdown did not attempt route cleanup")
			assert.Equal(t, tc.firewallErr != nil, runner.installed, "shutdown firewall state")
			assert.Empty(t, d.Status(t.Context()).DNS, "shutdown did not close DNS")
			entries := stopAudit(d)
			if assert.Len(t, entries, 1, "unexpected stop audit: %+v", entries) {
				assert.Equal(t, tc.wantResult, entries[0].Result)
				assert.NotContains(t, entries[0].Details, "fixture-private-")
			}
		})
	}
}

func TestRunPreservesStartupErrorAlongsideCleanupError(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "missing.yaml"), &gateRunner{})
	cleanupErr := errors.New("route release failed")
	d.routeRelease = func() error { return cleanupErr }
	err := d.Run(t.Context())
	require.ErrorIs(t, err, os.ErrNotExist, "Run did not preserve startup error")
	require.ErrorIs(t, err, cleanupErr, "Run did not preserve cleanup error")
	entries := stopAudit(d)
	if assert.Len(t, entries, 1, "unexpected stop audit after startup and cleanup failure: %+v", entries) {
		assert.Equal(t, "error", entries[0].Result)
	}
}

func stopAudit(d *Daemon) []journal.Entry {
	return d.Journal(journal.Audit).Find(journal.Query{Text: "Stop keenProxy"}, nil).Entries
}
