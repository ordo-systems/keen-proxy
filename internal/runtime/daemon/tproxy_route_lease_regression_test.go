package daemon

import (
	"errors"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTProxyRouteLeaseRegression(t *testing.T) {
	const old, replacement = "release old", "release replacement"
	inspectionErr := errors.New("synthetic route inspection failed")
	releaseErr := errors.New("synthetic owned route release failed")
	acquisitionErr := errors.New("synthetic route acquisition failed")
	wantRoute := netfilter.TProxyRoute{Mark: 0x2000, Table: 172}
	oldRoute := netfilter.TProxyRoute{Mark: 0x4000, Table: 171}
	tests := []struct {
		name                             string
		legacy, redirect, missingConfig  bool
		owned, pending, ready            bool
		checkErr, releaseErr, acquireErr error
		wantErr                          error
		wantCalls                        []string
		wantOwner                        string
		wantPending                      bool
	}{
		{name: "legacy_idle", legacy: true, missingConfig: true},
		{name: "redirect_skips_even_pending", redirect: true, missingConfig: true,
			owned: true, pending: true, wantOwner: old, wantPending: true},
		{name: "configuration_required", missingConfig: true},
		{name: "inspection_error_preserves_lease", pending: true, owned: true, checkErr: inspectionErr,
			wantErr: inspectionErr, wantCalls: []string{"inspect"}, wantOwner: old, wantPending: true},
		{name: "legacy_reuses_ready_pending_lease", legacy: true, pending: true, owned: true, ready: true,
			wantCalls: []string{"inspect"}, wantOwner: old},
		{name: "readiness_does_not_hide_inspection_error", pending: true, owned: true, ready: true, checkErr: inspectionErr,
			wantErr: inspectionErr, wantCalls: []string{"inspect"}, wantOwner: old},
		{name: "first_acquisition", wantCalls: []string{"inspect", "acquire"}, wantOwner: replacement},
		{name: "failed_release_stops_acquisition", owned: true, releaseErr: releaseErr,
			wantErr: releaseErr, wantCalls: []string{"inspect", old}, wantOwner: old, wantPending: true},
		{name: "failed_acquisition_owns_neither_lease", pending: true, owned: true, acquireErr: acquisitionErr,
			wantErr: acquisitionErr, wantCalls: []string{"inspect", old, "acquire"}},
		{name: "replacement_is_owned_after_release", pending: true, owned: true,
			wantCalls: []string{"inspect", old, "acquire"}, wantOwner: replacement},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Daemon{
				interceptionRuntime: interceptionRuntime{
					plan:                netfilter.Plan{Backend: model.FirewallBackendNFTables, Mode: model.InterceptTProxy, FWMark: 0x2000},
					routeReleasePending: tt.pending,
				},
			}
			if !tt.missingConfig {
				d.cfg = &model.Config{Intercept: model.Intercept{FWMark: 0x8000, RouteTable: 172}}
			}
			if tt.legacy {
				d.plan.Backend = model.FirewallBackendIPTables
			}
			if tt.redirect {
				d.plan.Mode = model.InterceptRedirect
			}

			var calls []string
			var releaseTried bool
			if tt.owned {
				d.route = oldRoute
				if tt.ready {
					d.route = wantRoute
				}
				d.routeRelease = func() error {
					calls = append(calls, old)
					if !releaseTried {
						releaseTried = true
						return tt.releaseErr
					}
					return nil
				}
			}
			initialRoute := d.route
			d.checkTProxyRoute = func(route netfilter.TProxyRoute) (bool, error) {
				calls = append(calls, "inspect")
				assert.Equal(t, wantRoute, route, "inspected route")
				return tt.ready, tt.checkErr
			}
			d.acquireTProxyRoute = func(route netfilter.TProxyRoute) (func() error, error) {
				calls = append(calls, "acquire")
				assert.Equal(t, wantRoute, route, "acquired route")
				return func() error {
					calls = append(calls, replacement)
					return nil
				}, tt.acquireErr
			}

			err := d.ensureTProxyRouteLocked()
			if tt.name == "configuration_required" {
				assert.EqualError(t, err, "no configuration for the TPROXY route", "missing configuration diagnostic")
			} else if tt.wantErr == nil {
				assert.NoError(t, err, "ensure route error")
			} else {
				assert.ErrorIs(t, err, tt.wantErr, "ensure route error")
			}
			if len(tt.wantCalls) == 0 {
				assert.Empty(t, calls, "route operations")
			} else {
				assert.Equal(t, tt.wantCalls, calls, "route operations")
			}
			wantRecorded := initialRoute
			if tt.wantOwner == replacement {
				wantRecorded = wantRoute
			}
			assert.Equal(t, wantRecorded, d.route, "recorded route")
			assert.Equal(t, tt.wantPending, d.routeReleasePending, "release pending")
			if tt.wantOwner != "" {
				require.NotNil(t, d.routeRelease, "owned release present, want owner %q", tt.wantOwner)
			} else {
				require.Nil(t, d.routeRelease, "owned release present, want no owner")
			}
			if tt.wantOwner != "" {
				before := len(calls)
				err := d.removeRouteLocked()
				assert.NoError(t, err, "cleanup of %q", tt.wantOwner)
				assert.Equal(t, []string{tt.wantOwner}, calls[before:], "cleanup of %q", tt.wantOwner)
				assert.Nil(t, d.routeRelease, "cleanup of %q: lease retained", tt.wantOwner)
				assert.False(t, d.routeReleasePending, "cleanup of %q: pending", tt.wantOwner)
			}
		})
	}
}
