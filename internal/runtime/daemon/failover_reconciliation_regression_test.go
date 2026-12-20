package daemon

import (
	"errors"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

func TestFailoverReconciliationWithoutLiveCore(t *testing.T) {
	// Deliberately leave the engine unstarted: it has no live selectors to
	// accept a repair. An unsuccessful retry must retain the fault and choice.
	d := Daemon{
		cfg: &model.Config{},
		failoverRuntime: failoverRuntime{
			chains: []compile.FailoverChain{{
				ID: "primary", Tag: "shared", Chain: []string{"primary", "direct"},
				BoundDirect: []compile.BoundDirectSelector{{Tag: "bound", Direct: "bound-direct"}},
			}},
			active:         map[string]string{"primary": "direct"},
			failoverErrors: map[string]error{"primary": errors.New("pending selector repair")},
		},
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reconcileFailoverLocked()
	status, _ := d.failoverInfoLocked()
	if got := status["primary"]; got.Active != "direct" || got.Error != "pending selector repair" {
		t.Errorf("failover status after rejected repair: active=%q error=%q", got.Active, got.Error)
	}
}
