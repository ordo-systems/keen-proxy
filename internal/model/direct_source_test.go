package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDirectSourcePolicy(t *testing.T) {
	var cfg Config
	if err := json.Unmarshal([]byte(`{
		"networks":[{"name":"LAN","cidr":"198.51.100.0/24","mode":"split","direct_source_ipv4":"192.0.2.90","direct_source_ipv6":"2001:0DB8::90"}],
		"clients":[
			{"name":"Inherit","mac":"02:00:00:00:00:01"},
			{"name":"Override","mac":"02:00:00:00:00:02","direct_source_ipv4":"192.0.2.78","direct_source_ipv6":"system"},
			{"name":"Reset IPv4","mac":"02:00:00:00:00:03","direct_source_ipv4":"system"}
		]
	}`), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	n := cfg.Networks[0]
	if got, want := n.DirectSource(), (DirectSource{IPv4: "192.0.2.90", IPv6: "2001:db8::90"}); got != want {
		t.Fatalf("network binding = %+v, want %+v", got, want)
	}
	for i, want := range []DirectSource{
		{IPv4: "192.0.2.90", IPv6: "2001:db8::90"},
		{IPv4: "192.0.2.78"},
		{IPv6: "2001:db8::90"},
	} {
		if got := cfg.Clients[i].DirectSource(n); got != want {
			t.Errorf("client %d binding = %+v, want %+v", i, got, want)
		}
	}
	if got := (Network{DirectSourceIPv4: "system"}).DirectSource(); got != (DirectSource{}) {
		t.Errorf("system network binding = %+v", got)
	}
}

func TestDirectSourceValidation(t *testing.T) {
	for _, tt := range []struct {
		name string
		ipv4 string
		ipv6 string
		want string
	}{
		{name: "IPv4 family", ipv4: "2001:db8::1", want: "direct_source_ipv4"},
		{name: "IPv6 family", ipv6: "192.0.2.1", want: "direct_source_ipv6"},
		{name: "IPv4-mapped IPv6", ipv6: "::ffff:192.0.2.1", want: "direct_source_ipv6"},
		{name: "CIDR", ipv4: "192.0.2.1/24", want: "direct_source_ipv4"},
		{name: "IPv4 broadcast", ipv4: "255.255.255.255", want: "direct_source_ipv4"},
		{name: "multicast", ipv6: "ff02::1", want: "direct_source_ipv6"},
		{name: "unspecified", ipv4: "0.0.0.0", want: "direct_source_ipv4"},
		{name: "link local", ipv6: "fe80::1", want: "direct_source_ipv6"},
		{name: "scoped literal", ipv6: "2001:db8::1%eth0", want: "direct_source_ipv6"},
		{name: "loopback", ipv4: "127.0.0.1", want: "direct_source_ipv4"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{
				Networks: []Network{{Name: "LAN", CIDR: "198.51.100.0/24", Mode: ModeSplit, DirectSourceIPv4: tt.ipv4, DirectSourceIPv6: tt.ipv6}},
				Clients:  []Client{{Name: "Client", MAC: "02:00:00:00:00:01", DirectSourceIPv4: tt.ipv4, DirectSourceIPv6: tt.ipv6}},
			}
			cfg.Defaults()
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "networks[0]."+tt.want) || !strings.Contains(err.Error(), "clients[0]."+tt.want) {
				t.Fatalf("validation = %v, want %s errors for both policy scopes", err, tt.want)
			}
		})
	}
}

func TestDirectSourcePinnedClientsWithoutBindings(t *testing.T) {
	cfg := Config{
		Clients: []Client{
			{Name: "Split", MAC: "02:00:00:00:00:01", IP: "198.51.100.42", Mode: ModeSplit},
			{Name: "Full", MAC: "02:00:00:00:00:02", IP: "198.51.100.42", Mode: ModeFull, Target: TargetDirect},
		},
	}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("duplicate pinned IPv4 without source bindings must remain valid: %v", err)
	}
}
