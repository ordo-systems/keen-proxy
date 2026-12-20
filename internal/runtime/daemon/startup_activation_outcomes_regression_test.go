package daemon

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/stretchr/testify/assert"
)

func TestStartupActivationOutcomesRegression(t *testing.T) {
	firstBlocker := errors.New("saved plan rejected during preflight")
	failure := errors.New("synthetic activation failure")
	invalidTree := fmt.Errorf("saved database tree: %w", geoip.ErrInvalidTree)
	for _, tt := range []struct {
		name        string
		blocked     error
		activateErr error
		nativeNFT   bool
		enrolled    bool
		pending     bool
		cancel      bool
		wantCalls   int
		wantBlocker error
		wantFatal   error
		wantGeo     bool
	}{
		{name: "preflight blocker skips callback", blocked: firstBlocker, wantBlocker: firstBlocker},
		{name: "successful callback", wantCalls: 1},
		{name: "callback cancellation is fatal", cancel: true, wantCalls: 1, wantFatal: context.Canceled},
		{name: "wrapped invalid tree starts recovery", activateErr: invalidTree, wantCalls: 1, wantBlocker: invalidTree, wantGeo: true},
		{name: "native installation failure is recoverable", activateErr: errInstallInterception, nativeNFT: true, wantCalls: 1, wantBlocker: errInstallInterception},
		{name: "enrollment alone does not mask an unrelated failure", activateErr: failure, enrolled: true, wantCalls: 1, wantFatal: failure},
		{name: "enrolled pending plan stays recoverable", activateErr: failure, enrolled: true, pending: true, wantCalls: 1, wantBlocker: failure},
		{name: "pending plan alone does not permit recovery", activateErr: failure, pending: true, wantCalls: 1, wantFatal: failure},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{}
			topology := &topology.Topology{}
			d := &Daemon{apply: applyRuntime{startupTopology: topology}, interceptionRuntime: interceptionRuntime{planPending: tt.pending}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			d.mu.Lock()
			defer d.mu.Unlock()
			blocker, fatal := d.tryStartupActivationLocked(ctx, cfg, tt.nativeNFT, tt.enrolled, tt.blocked,
				func(gotCtx context.Context, gotCfg *model.Config) error {
					calls++
					assert.True(t, gotCtx == ctx, "activation did not receive the original context")
					assert.Same(t, cfg, gotCfg, "activation did not receive the original configuration")
					assert.True(t, d.apply.startingInterception, "activation did not own the pending startup interception during the callback")
					assert.Same(t, topology, d.apply.startupTopology, "activation did not own the pending startup topology during the callback")
					if tt.cancel {
						cancel()
						return gotCtx.Err()
					}
					return tt.activateErr
				})
			assert.Equal(t, tt.wantBlocker, blocker, "activation blocker")
			assert.Equal(t, tt.wantFatal, fatal, "activation fatal error")
			assert.Equal(t, tt.wantCalls, calls, "activation callback count")
			assert.False(t, d.apply.startingInterception, "activation left interception ownership behind")
			assert.Nil(t, d.apply.startupTopology, "activation left startup topology ownership behind")
			assert.Equal(t, tt.wantGeo, d.apply.startupGeoRecovery, "startup geo recovery state")
			assert.Equal(t, tt.pending, d.planPending, "plan pending state")
		})
	}
}
