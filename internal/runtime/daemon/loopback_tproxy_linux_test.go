package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

// v1.2.2 accepted and saved loopback as a TPROXY ingress. The upgraded daemon
// must start without it instead of failing on a policy rule it cannot install.
func TestSavedLoopbackTProxyStartsWithoutIngress(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "lo"
	cfg.Intercept.Mode = model.InterceptTProxy
	runner := &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	d.readTopology = topology.ReadConfigTopology
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyReady}
	}
	legacyRules := 1
	d.retireLegacyTProxyRoute = func(route netfilter.TProxyRoute) error {
		assert.Equal(t, netfilter.TProxyRoute{Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable, Interfaces: []string{}}, route)
		legacyRules = 0
		return nil
	}
	d.acquireTProxyRoute = func(route netfilter.TProxyRoute) (func() error, error) {
		assert.Failf(t, "acquired a policy route", "%+v", route)
		return func() error { return nil }, nil
	}
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), func(ctx context.Context, cfg *model.Config) error {
		// Skip only the core and DNS: a transparent socket needs privileges.
		// The core step would also publish the candidate configuration.
		topo, err := d.prepareTopologyLocked(ctx, cfg, nil)
		if err != nil {
			return err
		}
		out, err := d.compileConfigLocked(cfg, topo, ndmsRouting{})
		if err != nil {
			return err
		}
		d.cfg = cfg
		return d.commitProtectedInterceptionLocked(ctx, cfg, topo, out.Plan, startupTiming{})
	})
	d.mu.Unlock()
	require.NoError(t, err)
	require.Nil(t, blocked, "startup fell back to management only")
	require.Zero(t, legacyRules, "startup kept the unscoped rule of the older release")
	require.Nil(t, d.routeRelease)

	lan, ingress, known, _ := d.AppliedIngress()
	require.True(t, known)
	require.Equal(t, "lo", lan.Interface, "startup rewrote the saved choice")
	require.Empty(t, ingress.Interfaces)
	require.Equal(t, []topology.IngressSkip{{Interface: "lo", Reason: "loopback interface"}}, ingress.Skipped)
}
