package model

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestDetourTLSValidationPreservesRawOutbound(t *testing.T) {
	const prefix = `connection "edge": detour: `
	const engine = "outbound.tls.engine must use Go TLS"
	const ech = "enabled outbound.tls.ech is not supported"
	for _, tc := range []struct {
		name string
		tls  any
		want []string
	}{
		{name: "absent"},
		{name: "not_an_object", tls: true, want: []string{"outbound.tls must be an object"}},
		{name: "default_engine", tls: map[string]any{"server_name": "edge.example"}},
		{name: "null_engine", tls: map[string]any{"engine": nil}},
		{name: "empty_engine", tls: map[string]any{"engine": ""}},
		{name: "go_engine", tls: map[string]any{"engine": "go"}},
		{name: "unsupported_engine", tls: map[string]any{"engine": "unknown"}, want: []string{engine}},
		{name: "non_string_engine", tls: map[string]any{"engine": []any{}}, want: []string{engine}},
		{name: "disabled_ech", tls: map[string]any{"ech": map[string]any{"enabled": false}}},
		{name: "enabled_ech", tls: map[string]any{"ech": map[string]any{"enabled": true}}, want: []string{ech}},
		{name: "malformed_ech", tls: map[string]any{"ech": []any{}}, want: []string{ech}},
		{
			name: "unsupported_fields",
			tls:  map[string]any{"Kernel_TX": false, "kernel_rx": false, "spoof": nil, "spoof_method": ""},
			want: []string{
				"outbound.tls.Kernel_TX is not supported",
				"outbound.tls.kernel_rx is not supported",
				"outbound.tls.spoof is not supported",
				"outbound.tls.spoof_method is not supported",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outbound := map[string]any{"type": "vless", "server": "203.0.113.10", "server_port": 443}
			if tc.tls != nil {
				outbound["tls"] = tc.tls
			}
			raw := func(value map[string]any) string {
				t.Helper()
				data, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				return string(data)
			}
			before := raw(outbound)
			cfg := &Config{Connections: []Connection{
				{ID: "edge", Type: ConnSingBox, Detour: "carrier", Outbound: outbound},
				testRouterCarrier(),
			}}
			cfg.Defaults()
			err := cfg.Validate()
			if raw(outbound) != before || raw(cfg.Connections[0].Outbound) != before {
				t.Errorf("validation changed raw outbound: input %#v, configured %#v; want %s", outbound, cfg.Connections[0].Outbound, before)
			}
			if len(tc.want) == 0 {
				if err != nil {
					t.Fatalf("validation error = %v; want none", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("validation succeeded; want %q", tc.want)
			}
			header, body, _ := strings.Cut(err.Error(), "\n  ")
			if header != "invalid configuration:" {
				t.Fatalf("unexpected validation error: %v", err)
			}
			lines := strings.Split(body, "\n  ")
			for i, line := range lines {
				message, ok := strings.CutPrefix(line, prefix)
				if !ok {
					t.Fatalf("unexpected diagnostic source: %q", line)
				}
				lines[i] = message
			}
			// TLS field diagnostics follow map iteration, not field order.
			slices.Sort(lines)
			if !slices.Equal(lines, tc.want) {
				t.Errorf("TLS diagnostics = %q; want %q", lines, tc.want)
			}
		})
	}
}
