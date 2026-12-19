package model

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestRouterCarrierOutboundFieldValidation(t *testing.T) {
	const prefix = `connection "edge": detour: `
	validate := func(t *testing.T, newOutbound func() map[string]any) error {
		t.Helper()
		outbound := newOutbound()
		cfg := &Config{Connections: []Connection{
			{ID: "edge", Type: ConnSingBox, Detour: "carrier", Outbound: outbound},
			testRouterCarrier(),
		}}
		cfg.Defaults()
		err := cfg.Validate()
		want := newOutbound()
		if got := cfg.Connections[0].Outbound; !reflect.DeepEqual(got, want) || !reflect.DeepEqual(outbound, want) {
			t.Errorf("validation changed raw outbound: configured %#v, input %#v, want %#v", got, outbound, want)
		}
		return err
	}
	check := func(t *testing.T, err error, first, fields, last []string) {
		t.Helper()
		if err == nil {
			t.Fatal("expected invalid outbound to be rejected")
		}
		lines := strings.Split(err.Error(), "\n  ")
		if len(lines) != 1+len(first)+len(fields)+len(last) || lines[0] != "invalid configuration:" {
			t.Fatalf("unexpected diagnostics: %v", err)
		}
		lines = lines[1:]
		for i, line := range lines {
			if !strings.HasPrefix(line, prefix) {
				t.Fatalf("unexpected diagnostic source: %q", line)
			}
			lines[i] = strings.TrimPrefix(line, prefix)
		}
		// Field diagnostics follow Go map iteration; the surrounding checks do not.
		middle := lines[len(first) : len(lines)-len(last)]
		slices.Sort(middle)
		slices.Sort(fields)
		if !slices.Equal(lines[:len(first)], first) || !slices.Equal(middle, fields) || !slices.Equal(lines[len(lines)-len(last):], last) {
			t.Errorf("diagnostics = %q; want %q followed by fields %q then %q", lines, first, fields, last)
		}
	}

	t.Run("canonical_unreserved_keys", func(t *testing.T) {
		if err := validate(t, func() map[string]any {
			return map[string]any{
				"type": "socks", "server": "2001:db8::10", "server_port": 1080,
				"udp_over_tcp": map[string]any{"enabled": true, "version": 2},
				"":             nil, "az09_": []any{"unchanged"},
			}
		}); err != nil {
			t.Fatalf("canonical unreserved keys were rejected: %v", err)
		}
	})

	t.Run("aliases_and_noncanonical_keys", func(t *testing.T) {
		keys := []string{"Server", "\u017ferver", "BIND_INTERFACE", "`a", "z{", "/0", "9:", "a-b", "a\x00b", "\xff"}
		err := validate(t, func() map[string]any {
			fields := map[string]any{"type": "socks", "server": "203.0.113.10", "version": "4"}
			for _, key := range keys {
				fields[key] = "not-normalized"
			}
			return fields
		})
		var want []string
		for _, key := range keys {
			want = append(want, fmt.Sprintf("outbound field %q must use its canonical name", key))
		}
		check(t, err, nil, want, nil)
	})

	t.Run("reserved_fields_are_rejected_by_presence", func(t *testing.T) {
		keys := []string{
			"bind_interface", "inet4_bind_address", "inet6_bind_address",
			"protect_path", "routing_mark", "netns", "tcp_multi_path",
			"domain_resolver", "domain_strategy", "network_strategy", "network_type",
			"fallback_network_type", "fallback_delay", "realm", "plugin", "plugin_opts",
		}
		err := validate(t, func() map[string]any {
			fields := map[string]any{"type": "trojan", "server": "203.0.113.10", "detour": nil}
			for _, key := range keys {
				fields[key] = nil
			}
			return fields
		})
		want := []string{"conflicts with outbound.detour"}
		for _, key := range keys {
			want = append(want, fmt.Sprintf("outbound field %q is not supported with a router interface carrier", key))
		}
		check(t, err, nil, want, nil)
	})

	t.Run("diagnostic_phases", func(t *testing.T) {
		err := validate(t, func() map[string]any {
			return map[string]any{
				"type": "socks", "server": "::ffff:127.0.0.1", "server_port": 1080,
				"udp_over_tcp": map[string]any{"enabled": true, "Enabled": false},
				"tls":          map[string]any{"ech": map[string]any{"enabled": true}},
				"Detour":       "not-normalized", "detour": "direct", "domain_resolver": "unused",
			}
		})
		check(t, err, []string{
			"server must be a non-virtual IP literal",
			"SOCKS5 requires udp_over_tcp with a router interface carrier",
		}, []string{
			`outbound field "Detour" must use its canonical name`,
			"conflicts with outbound.detour",
			`outbound field "domain_resolver" is not supported with a router interface carrier`,
		}, []string{"enabled outbound.tls.ech is not supported"})
	})
}
