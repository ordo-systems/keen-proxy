package model

import (
	"reflect"
	"testing"
)

func TestNormalizeConnectionLegacyPayloads(t *testing.T) {
	const (
		directLink        = "tt://?placeholder"
		paddedLink        = "\t tt://?placeholder "
		otherLink         = "tt://?different"
		otherProtocol     = "legacy trusttunnel connection also has another protocol section; refusing to drop it"
		missingLegacyLink = "legacy trusttunnel connection requires trusttunnel.link"
		clashingLinks     = "trusttunnel.link conflicts with link; refusing to drop either"
		clashingType      = `trusttunnel.link conflicts with type "singbox"; refusing to drop it`
		clashingSection   = `trusttunnel section conflicts with type "singbox"; refusing to drop it`
	)
	cases := []struct {
		name        string
		input       func() Connection
		wantErr     string
		clearLegacy bool
		wantLink    string
	}{
		{
			name: "legacy alone",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, TrustTunnel: &TrustTunnel{Link: paddedLink, Binary: "/synthetic/client", SocksPort: 17001}}
			},
			clearLegacy: true, wantLink: directLink,
		},
		{
			name: "legacy with equivalent current link",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Link: " " + directLink, TrustTunnel: &TrustTunnel{Link: paddedLink}}
			},
			clearLegacy: true, wantLink: directLink,
		},
		{
			name: "legacy with missing section",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Link: directLink}
			},
			wantErr: missingLegacyLink,
		},
		{
			name: "legacy link required even with current link",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Link: directLink, TrustTunnel: &TrustTunnel{Link: " \t "}}
			},
			wantErr: missingLegacyLink,
		},
		{
			name: "legacy with different link",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Link: otherLink, TrustTunnel: &TrustTunnel{Link: paddedLink}}
			},
			wantErr: "link conflicts with trusttunnel.link; refusing to drop either",
		},
		{
			name: "legacy with whitespace-only current link",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Link: " \t ", TrustTunnel: &TrustTunnel{Link: paddedLink}}
			},
			wantErr: "link conflicts with trusttunnel.link; refusing to drop either",
		},
		{
			name: "wireguard conflict before missing legacy",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, WireGuard: &WireGuard{}}
			},
			wantErr: otherProtocol,
		},
		{
			name: "amneziawg conflict before differing links",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, AmneziaWG: " \t ", Link: otherLink, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: otherProtocol,
		},
		{
			name: "empty outbound still conflicts",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Outbound: map[string]any{}, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: otherProtocol,
		},
		{
			name: "empty endpoint still conflicts",
			input: func() Connection {
				return Connection{Type: ConnTrustTunnel, Endpoint: map[string]any{}, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: otherProtocol,
		},
		{
			name: "current link without legacy section stays verbatim",
			input: func() Connection {
				return Connection{Type: ConnLink, Link: paddedLink}
			},
		},
		{
			name: "current link wins over equivalent legacy link without trimming",
			input: func() Connection {
				return Connection{Type: ConnLink, Link: paddedLink, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			clearLegacy: true, wantLink: paddedLink,
		},
		{
			name: "current link with obsolete process fields",
			input: func() Connection {
				return Connection{Type: ConnLink, Link: paddedLink, TrustTunnel: &TrustTunnel{Link: " \t ", Binary: "/synthetic/client"}}
			},
			clearLegacy: true, wantLink: paddedLink,
		},
		{
			name: "absent current and legacy links still drop obsolete section",
			input: func() Connection {
				return Connection{Type: ConnLink, TrustTunnel: &TrustTunnel{SocksPort: 17001}}
			},
			clearLegacy: true,
		},
		{
			name: "current whitespace does not adopt a legacy link",
			input: func() Connection {
				return Connection{Type: ConnLink, Link: " \t ", TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: "type link is missing link and also has trusttunnel.link; refusing to choose one",
		},
		{
			name: "current and legacy links disagree",
			input: func() Connection {
				return Connection{Type: ConnLink, Link: otherLink, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: clashingLinks,
		},
		{
			name: "link conflict before type conflict",
			input: func() Connection {
				return Connection{Type: ConnSingBox, Link: otherLink, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: clashingLinks,
		},
		{
			name: "matching links do not override the declared type",
			input: func() Connection {
				return Connection{Type: ConnSingBox, Link: paddedLink, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: clashingType,
		},
		{
			name: "absent current link does not override the declared type",
			input: func() Connection {
				return Connection{Type: ConnSingBox, TrustTunnel: &TrustTunnel{Link: directLink}}
			},
			wantErr: clashingType,
		},
		{
			name: "blank legacy section still conflicts with a non-link type",
			input: func() Connection {
				return Connection{Type: ConnSingBox, Link: paddedLink, TrustTunnel: &TrustTunnel{Link: " \t "}}
			},
			wantErr: clashingSection,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, want := tc.input(), tc.input()
			got.ID, got.Name, got.Disabled, got.Fallback = "synthetic", "Test connection", true, TargetDirect
			want.ID, want.Name, want.Disabled, want.Fallback = "synthetic", "Test connection", true, TargetDirect
			if tc.clearLegacy {
				want.Type, want.Link, want.TrustTunnel = ConnLink, tc.wantLink, nil
			}
			var wantErrs []string
			if tc.wantErr != "" {
				wantErrs = []string{`connection "synthetic": ` + tc.wantErr}
			}
			cfg := Config{Connections: []Connection{got}}
			for pass := 1; pass <= 2; pass++ {
				if errs := cfg.normalizeConnections(); !reflect.DeepEqual(errs, wantErrs) {
					t.Errorf("pass %d: diagnostics = %q, want %q", pass, errs, wantErrs)
				}
				if actual := cfg.Connections[0]; !reflect.DeepEqual(actual, want) {
					t.Errorf("pass %d: connection = %+v, want %+v", pass, actual, want)
				}
			}
		})
	}
}

func TestNormalizeConnectionDefaultsAndValidation(t *testing.T) {
	const link = "socks5://proxy.example:1080"
	fixture := func() []Connection {
		return []Connection{
			{ID: "first", Type: ConnTrustTunnel, TrustTunnel: &TrustTunnel{Link: " \t" + link}},
			{ID: "missing", Type: ConnTrustTunnel, TrustTunnel: &TrustTunnel{Link: "\t", Binary: "/synthetic/client"}},
			{ID: "both", Type: ConnLink, Link: link, TrustTunnel: &TrustTunnel{Link: " socks5://other.example:1080 "}},
			{ID: "last", Type: ConnLink, Link: link, TrustTunnel: &TrustTunnel{Link: " " + link + " "}},
		}
	}
	want := fixture()
	want[0] = Connection{ID: "first", Type: ConnLink, Link: link}
	want[3] = Connection{ID: "last", Type: ConnLink, Link: link}
	const wantErr = `invalid configuration:
  connection "missing": legacy trusttunnel connection requires trusttunnel.link
  connection "both": trusttunnel.link conflicts with link; refusing to drop either
  schema_version: version 1 is supported, got 2
  connection "both": multiple connection definitions; expected one`

	t.Run("Defaults", func(t *testing.T) {
		cfg := Config{Connections: fixture()}
		for pass := 1; pass <= 2; pass++ {
			cfg.Defaults()
			if !reflect.DeepEqual(cfg.Connections, want) {
				t.Errorf("Defaults pass %d: connections = %+v, want %+v", pass, cfg.Connections, want)
			}
		}
	})
	t.Run("Validate", func(t *testing.T) {
		cfg := Config{}
		cfg.Defaults()
		cfg.Connections = fixture()
		cfg.SchemaVersion = 2
		for pass := 1; pass <= 2; pass++ {
			if err := cfg.Validate(); err == nil || err.Error() != wantErr {
				t.Errorf("Validate pass %d: diagnostics =\n%v\nwant:\n%s", pass, err, wantErr)
			}
			if !reflect.DeepEqual(cfg.Connections, want) {
				t.Errorf("Validate pass %d: connections = %+v, want %+v", pass, cfg.Connections, want)
			}
		}
	})
}
