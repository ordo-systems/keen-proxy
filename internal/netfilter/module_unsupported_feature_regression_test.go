package netfilter

import "testing"

func TestKernelModuleEntryPointsRejectFictionalFeature(t *testing.T) {
	const feature = "synthetic-option"
	const wantVerified = false
	fw := &Firewall{}

	if err := fw.LoadKernelModule(t.Context(), feature); err != ErrModuleNotLoadable {
		t.Errorf("LoadKernelModule error = %v, want ErrModuleNotLoadable", err)
	}
	verified, err := fw.AutoloadKernelModule(t.Context(), feature)
	if verified != wantVerified || err != ErrModuleNotLoadable {
		t.Errorf("AutoloadKernelModule = (%t, %v), want (%t, ErrModuleNotLoadable)", verified, err, wantVerified)
	}
}
