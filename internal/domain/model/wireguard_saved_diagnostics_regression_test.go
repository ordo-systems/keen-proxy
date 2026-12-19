package model_test

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
	if err == nil {
		t.Fatal("invalid WireGuard fields were accepted")
	}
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
	if len(got) != len(want) {
		t.Fatalf("want %d diagnostics, got %d: %q", len(want), len(got), got)
	}
	for i, diagnostic := range want {
		if diagnostic.requireReason {
			reason, ok := strings.CutPrefix(got[i], diagnostic.text)
			if !ok || strings.TrimSpace(reason) == "" {
				t.Fatalf("diagnostic %d = %q; want prefix %q and nonblank reason", i, got[i], diagnostic.text)
			}
		} else if got[i] != diagnostic.text {
			t.Fatalf("diagnostic %d = %q; want %q", i, got[i], diagnostic.text)
		}
	}
}
