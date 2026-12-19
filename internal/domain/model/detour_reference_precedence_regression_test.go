package model

import (
	"fmt"
	"slices"
	"testing"
)

func TestTypedDetourReferencePrefersFirstDiagnostic(t *testing.T) {
	const where = `connections[0] "edge"`
	const standalone = `: detour: "carrier" must be a standalone WireGuard or AmneziaWG connection or a standalone router-interface connection`
	const reserved = `; use a standalone WireGuard, AmneziaWG, or router-interface connection`
	for _, tt := range []struct {
		name, detour string
		carrier      *Connection
		router       bool
		want         string
	}{
		{name: "absent"},
		{name: "self_before_lookup", detour: "edge", want: `: detour: cannot target the connection itself`},
		{name: "direct_before_lookup", detour: "direct", want: `: detour: cannot target "direct"` + reserved},
		{name: "block_before_lookup", detour: "block", want: `: detour: cannot target "block"` + reserved},
		{name: "unknown", detour: "missing", want: `: detour: unknown connection "missing"`},
		{name: "subscription_before_second_hop", detour: "carrier", carrier: &Connection{Type: ConnSingBox, Subscription: "feed", Detour: "another"}, want: standalone},
		{name: "disabled_second_hop_before_kind", detour: "carrier", carrier: &Connection{Type: ConnSingBox, Disabled: true, Detour: "another"},
			want: `: detour: "carrier" must not have a detour of its own; only one typed detour per path is supported`},
		{name: "unsupported_kind", detour: "carrier", carrier: &Connection{Type: ConnSingBox}, want: standalone},
		{name: "wireguard_kind", detour: "carrier", carrier: &Connection{Type: ConnWireGuard}},
		{name: "amneziawg_kind", detour: "carrier", carrier: &Connection{Type: ConnAmneziaWG}},
		{name: "classified_router_carrier", detour: "carrier", carrier: &Connection{Type: ConnSingBox}, router: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			source := Connection{ID: "edge", Detour: tt.detour}
			var got, want []string
			if tt.want != "" {
				want = []string{where + tt.want}
			}
			validateDetourReference(where, &source, tt.carrier, tt.router, func(format string, args ...any) {
				got = append(got, fmt.Sprintf(format, args...))
			})
			if !slices.Equal(got, want) {
				t.Errorf("detour diagnostics = %q; want %q", got, want)
			}
		})
	}
}
