package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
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
	require.EqualError(t, d.Apply(t.Context(), cfg), want)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, d.Apply(ctx, cfg), context.Canceled)
}

// Apply marks only failures from sing-box object construction, which can quote
// local files named by raw profiles. Validation and compile reasons stay
// unmarked so the API can show them to callers without the panel token.
func TestApplyMarksOnlyEngineConstructionErrors(t *testing.T) {
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	require.NoError(t, d.Apply(t.Context(), quietConfig(t)))
	certificate := filepath.Join(t.TempDir(), "certificate")
	require.NoError(t, os.WriteFile(certificate, []byte("not a certificate"), 0o600))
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
			require.Error(t, err, "want %q, engine construction %t", tc.want, tc.engine)
			if tc.want != "" {
				require.ErrorContains(t, err, tc.want)
			}
			if tc.engine {
				require.ErrorIs(t, err, ErrEngineApply)
			} else {
				require.NotErrorIs(t, err, ErrEngineApply)
			}
		})
	}
}
