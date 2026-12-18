package model

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateErrorOrderAndNormalization(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.SchemaVersion = 2
	c.System.LogLevel = "fatal"
	c.DNS.Listen = "0.0.0.0:7901"
	c.DNS.Fallback = "" // Validation is not a second application of Defaults.
	c.API.Listen = "0.0.0.0:7901"
	c.API.TLSKeyFile = "/synthetic/panel.key"
	c.API.NoTokenFrom = []string{"not-a-prefix"}
	c.DNS.Upstreams = []string{"http://192.0.2.1"}
	c.Connections = []Connection{
		{ID: "legacy", Type: ConnTrustTunnel, TrustTunnel: &TrustTunnel{Link: "  " + correctedQueryLink + " "}},
		{ID: "mixed", Type: ConnTrustTunnel, Link: correctedQueryLink, TrustTunnel: &TrustTunnel{Link: malformedQueryLink}},
		{ID: "peer", Type: ConnWireGuard, Detour: "peer", Fallback: TargetBlock},
		{ID: "failover-peer", Type: ConnSingBox, Outbound: map[string]any{"type": "socks"}},
		{ID: "peer", Type: ConnSingBox, Outbound: map[string]any{"type": "socks"}},
	}
	c.Subscriptions = []Subscription{{ID: "peer", URL: "https://feed.example/sub", Mode: SubscriptionAuto}}
	c.Failover.DownAfter = c.Failover.Interval - 1
	c.NDMSProfiles = []NDMSProfile{{ID: "policy"}, {ID: "policy"}}
	c.Groups = []Group{{Name: "foreign", Target: "missing", Countries: []string{"ru"}, NDMSProfiles: []string{"policy", "policy"}}}
	c.Networks = []Network{{Name: "home", CIDR: "2001:db8::/64", Mode: ModeFull}}
	c.Clients = []Client{{Name: "phone", MAC: "02:00:00:00:00:10", IP: "2001:db8::1", Target: TargetBlock}}

	want := `invalid configuration:
  connection "mixed": link conflicts with trusttunnel.link; refusing to drop either
  schema_version: version 1 is supported, got 2
  system.log_level: expected debug, info, warning, error or silent
  dns.listen: port 7901 is reserved for TCP interception
  api.listen: port 7901 is reserved for TCP interception
  api.no_token_from[0]: "not-a-prefix" requires a network such as 192.168.1.0/24
  dns.upstreams[0]: unknown scheme "http" (expected https, tls, or udp)
  connections[4]: duplicate id "peer"
  subscriptions[0] "peer": id collides with a connection; targets share one namespace
  connection "mixed": multiple connection definitions; expected one
  connection "peer": missing wireguard section
  connections[2] "peer": failover selector tag "failover-peer" collides with a connection id
  connections[2] "peer": detour: cannot target the connection itself
  connections[2] "peer": fallback must be a connection or direct, not block
  failover: interval must be at least 1 s; down_after and up_after must be at least interval
  ndms_profiles[1]: duplicate policy ID
  groups[0] "foreign": unknown target "missing"
  groups[0] "foreign" ndms_profiles[1]: duplicate policy ID
  groups[0] "foreign" countries[0]: "ru" requires an uppercase two-letter ISO code, such as RU
  networks[0].cidr: expected an IPv4 CIDR
  networks[0] "home": unknown target ""
  clients[0].ip: expected an IPv4 address
  clients[0] "phone": target block is not supported for devices
  api.tls_cert_file and api.tls_key_file must be set together`
	if err := c.Validate(); !errors.Is(err, ErrIncompletePanelTLS) || err.Error() != want {
		t.Errorf("Validate() =\n%v\nwant:\n%s", err, want)
	}
	if cn := c.Connections[0]; cn.Type != ConnLink || cn.Link != correctedQueryLink || cn.TrustTunnel != nil {
		t.Errorf("legacy connection was not normalized on failure: %+v", cn)
	}
	if cn := c.Connections[1]; cn.Type != ConnTrustTunnel || cn.Link != correctedQueryLink || cn.TrustTunnel == nil || cn.TrustTunnel.Link != malformedQueryLink {
		t.Errorf("conflicting payloads were not preserved: %+v", cn)
	}
	if c.DNS.Fallback != "" || c.Groups[0].Countries[0] != "ru" {
		t.Errorf("Validate applied defaults: dns.fallback = %q, country = %q", c.DNS.Fallback, c.Groups[0].Countries[0])
	}
}

func TestValidatePanelTLSOnItsOwn(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.API.TLSCertFile = "/synthetic/panel.crt"
	if err := c.Validate(); err != ErrIncompletePanelTLS {
		t.Errorf("cert without key: Validate() = %v, want the unwrapped TLS sentinel", err)
	}
	c.API.TLSKeyFile = "/synthetic/panel.key"
	if err := c.Validate(); err != nil {
		t.Errorf("cert and key: Validate() = %v", err)
	}
}

func TestValidateDNSListenPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		listen  string
		backend string
		fakeIP  bool
		want    string
	}{
		{"fixed port before wildcard", "192.0.2.1:0", FirewallBackendNFTables, true, "dns.listen: firewall.backend nftables requires a fixed nonzero port"},
		{"fake IP before multi-LAN", "192.0.2.1:7901", FirewallBackendIPTables, true, "fake_ip: requires the IPv4 wildcard DNS listen address (0.0.0.0)"},
		{"multi-LAN before reserved port", "192.0.2.1:7901", FirewallBackendIPTables, false, "dns.listen: multiple LAN interfaces require the IPv4 wildcard address (0.0.0.0)"},
		{"reserved port on wildcard", "0.0.0.0:7901", FirewallBackendIPTables, false, "dns.listen: port 7901 is reserved for TCP interception"},
		{"ordinary wildcard listener", "0.0.0.0:5354", FirewallBackendIPTables, false, ""},
		{"ephemeral port under iptables", "0.0.0.0:0", FirewallBackendIPTables, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{}
			c.Defaults()
			c.Intercept.Mode = InterceptTProxy
			c.LAN.AdditionalInterfaces = []string{"br1"}
			c.Firewall.Backend = tc.backend
			c.DNS.Listen = tc.listen
			c.Groups = []Group{{Name: "manual", Target: TargetDirect, FakeIP: tc.fakeIP, Entries: []string{"example.com"}}}

			var listenerErrors []string
			if err := c.Validate(); err != nil {
				if tc.want == "" {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				for _, line := range strings.Split(err.Error(), "\n  ") {
					if strings.HasPrefix(line, "dns.listen:") || strings.HasPrefix(line, "fake_ip: requires the IPv4 wildcard") {
						listenerErrors = append(listenerErrors, line)
					}
				}
			}
			if got := strings.Join(listenerErrors, "\n"); got != tc.want {
				t.Errorf("listener errors = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestValidateDraftReportsBaseErrorsBeforeDraftOnlyChecks(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.SchemaVersion = 2
	c.DNS.Upstreams = []string{"udp://192.0.2.1:0"}
	err := c.ValidateDraft()
	if want := "invalid configuration:\n  schema_version: version 1 is supported, got 2"; err == nil || err.Error() != want {
		t.Errorf("ValidateDraft() = %v, want %q", err, want)
	}
	c.SchemaVersion = 1
	err = c.ValidateDraft()
	if want := "invalid configuration:\n  dns.upstreams[0]: port must be a number from 1 to 65535"; err == nil || err.Error() != want {
		t.Errorf("ValidateDraft() = %v, want %q", err, want)
	}
}

func TestValidateDuplicateConnectionUsesFirstFallbackAndLastTarget(t *testing.T) {
	c := &Config{}
	c.Defaults()
	c.Connections = []Connection{
		{ID: "vpn", Type: ConnLink, Link: "socks5://192.0.2.1:1080", Fallback: "other"},
		{ID: "other", Type: ConnLink, Link: "socks5://192.0.2.2:1080", Fallback: "vpn"},
		{ID: "vpn", Type: ConnLink, Link: "socks5://192.0.2.3:1080", Subscription: "feed"},
	}
	c.Subscriptions = []Subscription{{ID: "feed", URL: "https://feed.example/sub", Mode: SubscriptionAuto}}
	c.Groups = []Group{{Name: "foreign", Target: "vpn"}}

	want := `invalid configuration:
  connections[2]: duplicate id "vpn"
  connections[1] "other": fallback cannot target subscription member "vpn"; target the subscription instead
  connections[0] "vpn": fallback cycle: vpn → other → vpn
  connections[1] "other": fallback cycle: other → vpn → other
  groups[0] "foreign": subscription member "vpn" is managed by its feed; target the subscription instead`
	if err := c.Validate(); err == nil || err.Error() != want {
		t.Errorf("Validate() =\n%v\nwant:\n%s", err, want)
	}
}
