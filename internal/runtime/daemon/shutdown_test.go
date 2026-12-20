package daemon

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
			if err := errors.Join(udp.Close(), tcp.Close()); err != nil {
				t.Fatalf("release DNS port reservation: %v", err)
			}
			go func() { done <- d.Run(ctx) }()
			waitStarted(t, d, done, d.apply.memoryDefault)

			routeReleased := false
			d.mu.Lock()
			runner.commitErr = tc.firewallErr
			d.routeRelease = func() error {
				routeReleased = true
				if len(stopAudit(d)) != 0 {
					t.Error("stop audit written before route cleanup completed")
				}
				return tc.routeErr
			}
			d.mu.Unlock()
			cancel()
			select {
			case err := <-done:
				if (err == nil) != (tc.wantResult == "info") ||
					errors.Is(err, firewallErr) != (tc.firewallErr != nil) ||
					errors.Is(err, routeErr) != (tc.routeErr != nil) {
					t.Errorf("Run returned unexpected cleanup result: %v", err)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("daemon did not stop")
			}
			if !routeReleased || runner.installed != (tc.firewallErr != nil) || d.Status(t.Context()).DNS != "" {
				t.Error("shutdown did not attempt both cleanups and close DNS")
			}
			if entries := stopAudit(d); len(entries) != 1 || entries[0].Result != tc.wantResult ||
				strings.Contains(entries[0].Details, "fixture-private-") {
				t.Errorf("unexpected stop audit: %+v", entries)
			}
		})
	}
}

func TestRunPreservesStartupErrorAlongsideCleanupError(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "missing.yaml"), &gateRunner{})
	cleanupErr := errors.New("route release failed")
	d.routeRelease = func() error { return cleanupErr }
	if err := d.Run(t.Context()); !errors.Is(err, os.ErrNotExist) || !errors.Is(err, cleanupErr) {
		t.Fatalf("Run did not preserve startup and cleanup errors: %v", err)
	}
	if entries := stopAudit(d); len(entries) != 1 || entries[0].Result != "error" {
		t.Errorf("unexpected stop audit after startup and cleanup failure: %+v", entries)
	}
}

func stopAudit(d *Daemon) []journal.Entry {
	return d.Journal(journal.Audit).Find(journal.Query{Text: "Stop keenProxy"}, nil).Entries
}
