package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
)

func TestLoadKernelModuleRejectsFictionalFeature(t *testing.T) {
	d := &Daemon{}
	if err := d.LoadKernelModule(t.Context(), "synthetic-unsupported-feature"); err != kmods.ErrModuleNotLoadable {
		t.Fatalf("LoadKernelModule error = %v, want ErrModuleNotLoadable", err)
	}
}
