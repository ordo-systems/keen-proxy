package daemon

import (
	"context"
	"errors"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestApplyBlockedRouterTransportValidationErrors(t *testing.T) {
	d := New(Options{RuleSetDir: t.TempDir()})
	cfg := &model.Config{Connections: []model.Connection{
		{
			ID: "carrier", Type: model.ConnSingBox, Disabled: true,
			Outbound: map[string]any{"type": "direct", "bind_interface": "kp-carrier"},
		},
		{
			ID: "child", Type: model.ConnLink, Detour: "carrier",
			Link: "vless://11111111-2222-3333-4444-555555555555@198.51.100.2:8443?type=tcp",
		},
		{
			// This profile is not behind the disabled carrier and lacks the TLS required by the core.
			ID: "invalid", Type: model.ConnSingBox,
			Outbound: map[string]any{"type": "anytls", "server": "198.51.100.2", "server_port": 443, "password": "test-password"},
		},
	}}
	const want = "core rejected connection parameters: check type, required fields, and keys"
	if err := d.Apply(t.Context(), cfg); err == nil || err.Error() != want {
		t.Fatalf("Apply returned %v, want %q", err, want)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := d.Apply(ctx, cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Apply returned %v, want %v", err, context.Canceled)
	}
}
