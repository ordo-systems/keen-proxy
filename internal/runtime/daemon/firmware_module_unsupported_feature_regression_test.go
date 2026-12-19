package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestLoadKernelModuleRejectsFictionalFeature(t *testing.T) {
	d := &Daemon{}
	if err := d.LoadKernelModule(t.Context(), "synthetic-unsupported-feature"); err != netfilter.ErrModuleNotLoadable {
		t.Fatalf("LoadKernelModule error = %v, want ErrModuleNotLoadable", err)
	}
}
