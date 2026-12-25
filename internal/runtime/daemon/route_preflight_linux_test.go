//go:build linux

package daemon

import (
	"errors"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/require"
)

func TestFailedRouteRollbackKeepsCleanupOwnership(t *testing.T) {
	d := &Daemon{cfg: &model.Config{Intercept: model.Intercept{RouteTable: 120}}}
	d.plan = netfilter.Plan{Mode: model.InterceptTProxy, FWMark: 0x2000, Interfaces: []string{"br0", "br2"}}
	want := tproxyRouteFor(d.cfg, d.plan.Interfaces)
	want.Mark = d.plan.FWMark
	failure := errors.New("synthetic failed acquisition and rollback")
	residual := &netfilter.TProxyRouteLease{}
	d.checkTProxyRoute = func(netfilter.TProxyRoute) (bool, error) { return false, nil }
	d.acquireTProxyRoute = func(route netfilter.TProxyRoute) (func() error, error) {
		return d.recordRouteLease(route, residual, failure)
	}
	require.ErrorIs(t, d.ensureTProxyRouteLocked(), failure)
	require.NotNil(t, d.routeRelease, "residual ownership was lost")
	require.True(t, d.routeReleasePending)
	require.Same(t, residual, d.routeLease)
	require.Equal(t, want, d.route)

	require.NoError(t, d.removeRouteLocked(), "shutdown cleanup")
	require.Nil(t, d.routeRelease)
	require.False(t, d.routeReleasePending)

	d.acquireTProxyRoute = func(route netfilter.TProxyRoute) (func() error, error) {
		return d.recordRouteLease(route, nil, failure)
	}
	require.ErrorIs(t, d.ensureTProxyRouteLocked(), failure)
	require.Nil(t, d.routeRelease, "a complete rollback leaves nothing to release")
	require.False(t, d.routeReleasePending)
}
