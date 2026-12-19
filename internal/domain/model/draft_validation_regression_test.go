package model

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestDraftValidationOrdersBaseDNSAndActiveWireGuard(t *testing.T) {
	active := detourWGConnection("active", "peer.example:0", "")
	active.WireGuard.Peer.AllowedIPs = []string{"not-a-prefix"}
	member := detourWGConnection("member", ":51820", "")
	member.Subscription = "enabled-feed"
	disabledMember := detourWGConnection("disabled-member", ":51820", "")
	disabledMember.Subscription = "disabled-feed"
	disabled := detourWGConnection("disabled", ":51820", "")
	disabled.Disabled = true
	cfg := &Config{
		Subscriptions: []Subscription{
			{ID: "enabled-feed", URL: "https://feed.example/enabled"},
			{ID: "disabled-feed", URL: "https://feed.example/disabled", Disabled: true},
		},
		Connections: []Connection{disabledMember, active, disabled, member},
	}
	cfg.Defaults()
	cfg.DNS.Upstreams = []string{"udp://192.0.2.1:0", "192.0.2.2", "tls://dns.example:0"}
	current := func() *Config {
		t.Fatal("ordinary draft must not read the current snapshot")
		return nil
	}

	cfg.API.TLSKeyFile = "synthetic-key"
	if err := cfg.ValidateDraftAgainst(current); !errors.Is(err, ErrIncompletePanelTLS) {
		t.Fatalf("base error = %v; want incomplete panel TLS", err)
	}
	cfg.API.TLSKeyFile = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("saved configuration must still load: %v", err)
	}
	want := strings.Join([]string{
		"invalid configuration:",
		"  dns.upstreams[0]: port must be a number from 1 to 65535",
		"  dns.upstreams[2]: port must be a number from 1 to 65535",
		`  connection "active": peer.endpoint: port must be a number from 1 to 65535`,
		`  connection "active": private_key: must be a 32-byte key in standard base64`,
		`  connection "active": peer.public_key: must be a 32-byte key in standard base64`,
		`  connection "active": peer.allowed_ips[0]: must be a CIDR prefix`,
		`  connection "member": peer.endpoint: missing host`,
		`  connection "member": private_key: must be a 32-byte key in standard base64`,
		`  connection "member": peer.public_key: must be a 32-byte key in standard base64`,
	}, "\n")
	if err := cfg.ValidateDraftAgainst(current); err == nil || err.Error() != want {
		t.Fatalf("draft error = %v; want %q", err, want)
	}
}

func TestDraftValidationRetainsOnlyUnchangedInactiveLegacyLinks(t *testing.T) {
	const legacy = "anytls://fixture-password@192.0.2.12:443?security=none"
	const legacyError = `connection "legacy": link: security="none" is not supported: TLS is required`
	const malformedError = `connection "malformed": link has a malformed query; correct the link and apply`
	for _, tc := range []struct {
		name        string
		change      func(*Config, *Config)
		nilSnapshot bool
		want        string
	}{
		{name: "both inactive"},
		{name: "nil snapshot", nilSnapshot: true, want: "invalid configuration:\n  " + legacyError + "\n  " + malformedError},
		{name: "changed saved ID", change: func(_, saved *Config) { saved.Connections[0].ID = "other" }, want: "invalid configuration:\n  " + legacyError},
		{name: "changed saved type", change: func(_, saved *Config) { saved.Connections[0].Type = ConnSingBox }, want: "invalid configuration:\n  " + legacyError},
		{name: "changed saved feed", change: func(_, saved *Config) { saved.Connections[0].Subscription = "other" }, want: "invalid configuration:\n  " + legacyError},
		{name: "changed saved link", change: func(_, saved *Config) { saved.Connections[0].Link = correctedQueryLink }, want: "invalid configuration:\n  " + legacyError},
		{name: "enabled connection", change: func(cfg, _ *Config) { cfg.Connections[0].Disabled = false }, want: "invalid configuration:\n  " + legacyError},
		{name: "enabled feed", change: func(cfg, _ *Config) { cfg.Subscriptions[0].Disabled = false }, want: "invalid configuration:\n  " + malformedError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				Subscriptions: []Subscription{{ID: "feed", Disabled: true, URL: "https://feed.example/profiles"}},
				Connections: []Connection{
					{ID: "legacy", Type: ConnLink, Link: legacy, Disabled: true},
					{ID: "malformed", Type: ConnLink, Link: malformedQueryLink, Subscription: "feed"},
				},
			}
			cfg.Defaults()
			saved := cfg.Clone()
			// Saved activation and unrelated metadata do not participate in matching.
			saved.Connections[0].Disabled = false
			saved.Connections[1].Name = "saved name"
			saved.Subscriptions[0].Disabled = false
			if tc.change != nil {
				tc.change(cfg, saved)
			}
			cfg = cfg.Clone() // Match the round-trip representation before comparing ownership.
			savedBefore, draftBefore := saved.Clone(), cfg.Clone()
			reads := 0
			err := cfg.ValidateDraftAgainst(func() *Config {
				reads++
				if tc.nilSnapshot {
					return nil
				}
				return saved
			})
			if reads != 1 {
				t.Errorf("snapshot reads = %d; want 1", reads)
			}
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || err.Error() != tc.want) {
				t.Errorf("draft error = %v; want %q", err, tc.want)
			}
			if !reflect.DeepEqual(saved, savedBefore) || !reflect.DeepEqual(cfg, draftBefore) {
				t.Error("validation rewrote the canonical draft or saved snapshot")
			}
		})
	}
}

func TestDraftValidationNormalizesDraftButNotSavedSnapshot(t *testing.T) {
	const link = malformedQueryLink
	cfg := &Config{}
	cfg.Defaults()
	cfg.Connections = []Connection{{
		ID: "legacy", Type: ConnTrustTunnel, Disabled: true,
		TrustTunnel: &TrustTunnel{Link: " " + link + " "},
	}}
	saved := cfg.Clone()
	savedBefore := saved.Clone()
	calls := 0
	err := cfg.ValidateDraftAgainst(func() *Config {
		calls++
		cn := cfg.Connections[0]
		if cn.Type != ConnLink || cn.Link != link || cn.TrustTunnel != nil {
			t.Errorf("snapshot requested before draft normalization: %+v", cn)
		}
		return saved
	})
	const want = "invalid configuration:\n  " + `connection "legacy": link has a malformed query; correct the link and apply`
	if calls != 1 || err == nil || err.Error() != want {
		t.Fatalf("snapshot reads = %d, error = %v; want 1 and %q", calls, err, want)
	}
	if !reflect.DeepEqual(saved, savedBefore) {
		t.Fatal("validation normalized the saved snapshot in place")
	}
}

func TestDraftValidationChecksCurrentDraftAfterSnapshotCallback(t *testing.T) {
	cfg := &Config{Connections: []Connection{
		detourWGConnection("wg", "192.0.2.1:51820", ""),
		{ID: "retained", Type: ConnLink, Link: malformedQueryLink, Disabled: true},
	}}
	cfg.Defaults()
	saved := cfg.Clone()
	err := cfg.ValidateDraftAgainst(func() *Config {
		// The draft-only pass has historically read the live draft after base validation.
		cfg.Connections[0].WireGuard = nil
		cfg.DNS.Upstreams = []string{"unknown://dns.example", "udp://192.0.2.1:0"}
		return saved
	})
	const want = "invalid configuration:\n  dns.upstreams[1]: port must be a number from 1 to 65535"
	if err == nil || err.Error() != want {
		t.Fatalf("draft error = %v; want %q", err, want)
	}
}
