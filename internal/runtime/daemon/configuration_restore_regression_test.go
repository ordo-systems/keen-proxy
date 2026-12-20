package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigurationRestoreFailurePreservesAcceptedState(t *testing.T) {
	readFailure := errors.New("fixture ingress snapshot interrupted")
	for _, tt := range []struct {
		name        string
		cancel      bool
		readErr     error
		scope       string
		sameIngress bool
		wantCause   error
		wantStage   string
		wantDetail  string
		wantFresh   bool
	}{
		{name: "cancellation precedes discovery", cancel: true, readErr: readFailure,
			wantCause: context.Canceled, wantStage: "prepare runtime topology snapshot"},
		{name: "read failure precedes scope validation", readErr: readFailure, scope: "fixture scope unavailable",
			wantCause: readFailure, wantStage: "prepare runtime topology snapshot"},
		{name: "scope failure precedes compilation", scope: "fixture scope unavailable",
			wantCause: compile.ErrOpenWrtScopeTopology, wantDetail: "fixture scope unavailable"},
		{name: "compile failure restores routing neighbors but keeps observations", wantStage: "compile configuration",
			wantDetail: "missing scoped group", wantFresh: true},
		{name: "unchanged ingress preserves prior observations", sameIngress: true, wantStage: "compile configuration",
			wantDetail: "missing scoped group"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancel {
				cancel()
			}
			d, cfg := configurationRestoreFixture(t)
			// A missing group stops compilation before any runtime dependency can start.
			cfg.OpenWrtScope = &model.OpenWrtScope{Group: "missing"}
			rollbackInterface := "br-accepted"
			if tt.sameIngress {
				rollbackInterface = "br-observed"
			}
			d.apply.rollbackIngress = []string{rollbackInterface}
			reads := 0
			d.readTopology = func(candidate *model.Config) (topology.Topology, error) {
				reads++
				assert.Same(t, cfg, candidate, "discovery used the draft instead of the rollback configuration")
				return topology.Topology{PrimaryIfIndex: 43, ScopeUnavailable: tt.scope,
					Ingress: topology.IngressSelection{Interfaces: []string{"br-observed"}}}, tt.readErr
			}
			d.mu.Lock()
			err := d.restoreConfigurationLocked(ctx, cfg, d.apply.rollbackIngress, d.plan.Interfaces)
			d.mu.Unlock()
			assert.Error(t, err)
			if tt.wantCause != nil {
				assert.ErrorIs(t, err, tt.wantCause)
			}
			if tt.wantStage != "" {
				assert.Equal(t, tt.wantStage, configFailureStage(err))
			}
			if tt.wantDetail != "" {
				assert.ErrorContains(t, err, tt.wantDetail)
			}
			wantReads := 1
			if tt.cancel {
				wantReads = 0
			}
			assert.Equal(t, wantReads, reads, "topology read count (canceled=%t)", tt.cancel)
			wantPlan := netfilter.Plan{Mode: model.InterceptRedirect, Interfaces: []string{"br-draft"}}
			wantTopology := topology.Topology{PrimaryIfIndex: 42, Ingress: topology.IngressSelection{
				Interfaces: []string{"br-draft"},
			}}
			assert.Equal(t, "draft", d.cfg.Revision, "failure disturbed accepted recovery state")
			assert.Same(t, cfg, d.live.Load(), "failure disturbed accepted recovery state")
			assert.Same(t, cfg, d.apply.rollbackPending, "failure disturbed accepted recovery state")
			assert.Equal(t, []string{rollbackInterface}, d.apply.rollbackIngress, "failure disturbed accepted recovery state")
			assert.Equal(t, wantTopology, d.topology, "failure disturbed accepted recovery state")
			assert.Equal(t, wantPlan, d.plan, "failure disturbed accepted recovery state")
			assert.True(t, d.planOn, "failure disturbed accepted recovery state")
			assert.True(t, d.planPending, "failure disturbed accepted recovery state")
			assert.False(t, d.planDetachPending, "failure disturbed accepted recovery state")
			assert.False(t, d.dnsResumeAfterFirewall, "failure disturbed accepted recovery state")
			assert.False(t, d.dependenciesPending, "failure disturbed accepted recovery state")
			assert.Equal(t, configurationRestoreAcceptedNeighbors(), d.neighbors, "routing neighbors")
			wantOwners := map[netip.Addr]string{netip.MustParseAddr("192.0.2.11"): "02:00:00:00:00:11"}
			if tt.wantFresh {
				// Both conflicting addresses on the one eligible LAN remain evidence
				// because the configuration still has an additional LAN.
				wantOwners = map[netip.Addr]string{
					netip.MustParseAddr("192.0.2.21"): "02:00:00:00:00:22",
					netip.MustParseAddr("192.0.2.22"): "02:00:00:00:00:22",
				}
			}
			assert.Equal(t, wantOwners, d.observedOwners, "journal ownership")
			_, err = os.Stat(d.opt.RuleSetDir)
			assert.ErrorIs(t, err, os.ErrNotExist, "preparation failure reached rule-set storage")
		})
	}
}

func configurationRestoreFixture(t *testing.T) (*Daemon, *model.Config) {
	t.Helper()
	cfg := &model.Config{}
	cfg.Defaults()
	cfg.Revision = "accepted"
	cfg.LAN.Interface = "br-observed"
	cfg.LAN.AdditionalInterfaces = []string{"br-secondary"}
	cfg.Intercept.Mode = model.InterceptRedirect
	cfg.DNS.Listen = "127.0.0.1:1053"
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.21 0x1 0x2 02:00:00:00:00:22 * br-observed
192.0.2.22 0x1 0x2 02:00:00:00:00:22 * br-observed
192.0.2.23 0x1 0x2 02:00:00:00:00:23 * br-ineligible
`
	dir := t.TempDir()
	path := filepath.Join(dir, "arp")
	require.NoError(t, os.WriteFile(path, []byte(arp), 0o600))
	oldIP := netip.MustParseAddr("192.0.2.11")
	const oldMAC = "02:00:00:00:00:11"
	d := &Daemon{
		cfg:   &model.Config{Revision: "draft"},
		apply: applyRuntime{rollbackPending: cfg},
		opt: Options{ARPPath: path, RuleSetDir: filepath.Join(dir, "rules"), WatchInterval: time.Hour,
			Firewall: &netfilter.Firewall{Run: firewallPlanRunner{}}},
		log: slog.New(slog.DiscardHandler),
		interceptionRuntime: interceptionRuntime{
			plan: netfilter.Plan{Mode: model.InterceptRedirect, Interfaces: []string{"br-draft"}},
			topology: topology.Topology{PrimaryIfIndex: 42, Ingress: topology.IngressSelection{
				Interfaces: []string{"br-draft"},
			}},
			planOn:           true,
			planPending:      true,
			ingressInstalled: true,
		},
		deviceRuntime: deviceRuntime{
			neighbors:      configurationRestoreAcceptedNeighbors(),
			observedOwners: map[netip.Addr]string{oldIP: oldMAC},
		},
	}
	d.live.Store(cfg)
	return d, cfg
}

// Each call owns a fresh map so in-place changes cannot alter the expectation.
func configurationRestoreAcceptedNeighbors() devices.Neighbors {
	return devices.Neighbors{Unique: map[string]devices.ARPBinding{
		"02:00:00:00:00:11": {IP: netip.MustParseAddr("192.0.2.11"), Interface: "br-accepted"},
	}}
}
