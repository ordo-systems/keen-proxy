package model_test

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestSavedWireGuardReportsAllOrdinaryFieldDiagnostics(t *testing.T) {
	cfg := model.Config{Connections: []model.Connection{{
		ID: "tunnel", Type: model.ConnWireGuard,
		WireGuard: &model.WireGuard{
			Address: []string{"192.0.2.10", "192.0.2.11/32", "2001:db8::10"},
			Peer:    model.WGPeer{Endpoint: "peer.example"},
		},
	}}}
	cfg.Defaults()

	err := cfg.Validate()
	require.Error(t, err, "invalid WireGuard fields were accepted")
	got := strings.Split(err.Error(), "\n")
	want := []struct {
		text          string
		requireReason bool
	}{
		{"invalid configuration:", false},
		{`  connection "tunnel": empty private_key`, false},
		{`  connection "tunnel": address "192.0.2.10": `, true},
		{`  connection "tunnel": address "2001:db8::10": `, true},
		{`  connection "tunnel": peer.endpoint: `, true},
		{`  connection "tunnel": empty peer.public_key`, false},
	}
	require.Len(t, got, len(want))
	for i, diagnostic := range want {
		if diagnostic.requireReason {
			reason, ok := strings.CutPrefix(got[i], diagnostic.text)
			require.True(t, ok, "diagnostic %d = %q; want prefix %q", i, got[i], diagnostic.text)
			require.NotEmpty(t, strings.TrimSpace(reason), "diagnostic %d = %q; want nonblank reason after prefix %q", i, got[i], diagnostic.text)
		} else {
			require.Equal(t, diagnostic.text, got[i], "diagnostic %d", i)
		}
	}
}
