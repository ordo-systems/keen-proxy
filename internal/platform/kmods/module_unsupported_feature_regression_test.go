package kmods

import "testing"

func TestKernelModuleEntryPointsRejectFictionalFeature(t *testing.T) {
	const feature = "synthetic-option"
	const wantVerified = false

	if err := Load(t.Context(), "", feature); err != ErrModuleNotLoadable {
		t.Errorf("Load error = %v, want ErrModuleNotLoadable", err)
	}
	verified, err := Autoload(t.Context(), "", feature)
	if verified != wantVerified || err != ErrModuleNotLoadable {
		t.Errorf("Autoload = (%t, %v), want (%t, ErrModuleNotLoadable)", verified, err, wantVerified)
	}
}
