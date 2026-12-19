package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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

// Apply marks only failures from sing-box object construction, which can quote
// local files named by raw profiles. Validation and compile reasons stay
// unmarked so the API can show them to callers without the panel token.
func TestApplyMarksOnlyEngineConstructionErrors(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	if err := d.Apply(t.Context(), quietConfig(t)); err != nil {
		t.Fatal(err)
	}
	certificate := filepath.Join(t.TempDir(), "certificate")
	if err := os.WriteFile(certificate, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		connection []model.Connection
		want       string
		engine     bool
	}{
		{"fallback cycle", []model.Connection{
			{ID: "fi", Type: model.ConnLink, Link: "socks5://203.0.113.1:1080", Fallback: "nl"},
			{ID: "nl", Type: model.ConnLink, Link: "socks5://203.0.113.2:1080", Fallback: "fi"},
		}, "fallback cycle", false},
		{"engine construction", []model.Connection{{ID: "raw", Type: model.ConnSingBox, Outbound: map[string]any{
			"type": "trojan", "server": "192.0.2.1", "server_port": 443, "password": "p",
			"tls": map[string]any{"enabled": true, "server_name": "example.com", "certificate_path": certificate},
		}}}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			draft := d.Config()
			draft.Revision = ""
			draft.Connections = tc.connection
			err := d.Apply(t.Context(), draft)
			if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, ErrEngineApply) != tc.engine {
				t.Fatalf("Apply returned %v; want %q, engine construction %t", err, tc.want, tc.engine)
			}
		})
	}
}
