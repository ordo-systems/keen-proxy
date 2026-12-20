package daemon

import (
	"errors"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
)

func TestFailoverReconciliationWithoutLiveCore(t *testing.T) {
	// Deliberately leave the engine unstarted: it has no live selectors to
	// accept a repair. An unsuccessful retry must retain the fault and choice.
	d := Daemon{
		cfg: &model.Config{},
		failover: failoverRuntime{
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
	got := status["primary"]
	assert.Equal(t, "direct", got.Active, "failover status after rejected repair")
	assert.Equal(t, "pending selector repair", got.Error, "failover status after rejected repair")
}
