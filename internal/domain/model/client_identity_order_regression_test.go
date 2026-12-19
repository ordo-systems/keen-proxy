package model

import (
	"slices"
	"testing"
)

func TestClientIdentityValidationDiagnosticOrder(t *testing.T) {
	for _, tt := range []struct {
		name    string
		clients []Client
		want    string
	}{
		{
			name: "invalid_fields_in_phase_order",
			clients: []Client{{
				Name: "device", MAC: "not-a-mac", IP: "2001:db8::11",
				Mode: "other", Target: "missing", DirectSourceIPv4: "2001:db8::5",
			}},
			want: `
  clients[0].direct_source_ipv4: expected a global unicast IPv4 address or system
  clients[0] "device": mac: address not-a-mac: invalid MAC address
  clients[0].ip: expected an IPv4 address
  clients[0] "device": unknown mode "other"
  clients[0] "device": unknown target "missing"`,
		},
		{
			name: "normalized_mac_and_conflicting_pins",
			clients: []Client{
				{Name: "first", MAC: "02:00:00:00:00:AB", IP: "192.0.2.10", DirectSourceIPv4: "192.0.2.100"},
				{Name: "second", MAC: "02-00-00-00-00-ab", IP: "192.0.2.10", DirectSourceIPv4: "192.0.2.101", Target: TargetBlock},
				{Name: "third", MAC: "02:00:00:00:00:AC", IP: "192.0.2.10", DirectSourceIPv4: "192.0.2.101"},
				{Name: "fourth", MAC: "02:00:00:00:00:AD", IP: "192.0.2.10", DirectSourceIPv4: "192.0.2.100"},
			},
			want: `
  clients[1] "second": duplicate mac 02:00:00:00:00:ab
  clients[1].ip: shares a pinned IPv4 with clients[0] but has a different effective Direct source
  clients[1] "second": target block is not supported for devices
  clients[2].ip: shares a pinned IPv4 with clients[0] but has a different effective Direct source`,
		},
		{
			name: "optional_and_compatible_pins",
			clients: []Client{
				{Name: "unpinned", MAC: "02:00:00:00:00:01"},
				{Name: "ordinary", MAC: "02:00:00:00:00:02", IP: "198.51.100.10"},
				{Name: "same_source", MAC: "02:00:00:00:00:03", IP: "198.51.100.10", DirectSourceIPv4: "system", Target: TargetDirect},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{Clients: slices.Clone(tt.clients)}
			cfg.Defaults()
			assertGroupLANValidation(t, cfg.Validate(), tt.want)
			if !slices.Equal(cfg.Clients, tt.clients) {
				t.Errorf("clients changed: %+v; want %+v", cfg.Clients, tt.clients)
			}
		})
	}
}
