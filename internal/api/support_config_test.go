package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestSupportConfigKeepsPolicyTopologyWithoutExposingUserValues(t *testing.T) {
	confirmationDigest := strings.Repeat("bc", 32)
	c := &model.Config{
		SchemaVersion: 1,
		API: model.API{
			Listen: "192.0.2.9:8086", TokenFile: "/opt/PRIVATE-token", NoTokenFrom: []string{"192.0.2.0/24"},
			TLSCertFile: "/opt/PRIVATE-panel-cert", TLSKeyFile: "/opt/PRIVATE-panel-key",
		},
		LAN: model.LAN{
			Interface: "PRIVATE-lan", WAN: "PRIVATE-wan",
			AdditionalInterfaces: []string{"PRIVATE-guest", "PRIVATE-tunnel"},
			AdditionalWANs:       []string{"PRIVATE-spare-wan", "PRIVATE-policy-wan"},
			ConfirmedLANs:        map[string]string{"PRIVATE-tunnel": confirmationDigest},
			StrictIngress:        true,
		},
		DNS: model.DNS{
			Route: "connection", Connection: "PRIVATE-main", Failure: "strict",
			Upstreams: []string{"https://PRIVATE-resolver.example:8443/PRIVATE-query?token=PRIVATE-query-token", "198.51.100.8", "PRIVATE-invalid-resolver"},
			Bootstrap: map[string]string{"PRIVATE-resolver.example": "198.51.100.8"},
		},
		Intercept: model.Intercept{Mode: model.InterceptTProxy, TCPPort: 7901},
		Failover:  model.Failover{URL: "https://PRIVATE-probe.example", Interval: 20},
		Connections: []model.Connection{
			{ID: "PRIVATE-main", Name: "PRIVATE-display", Type: model.ConnSingBox,
				Outbound: map[string]any{"type": "vless", "unknown": map[string]any{"value": "PRIVATE-nested-secret"}}, Fallback: "PRIVATE-spare"},
			{ID: "PRIVATE-spare", Type: model.ConnWireGuard, WireGuard: &model.WireGuard{
				PrivateKey: "PRIVATE-wg-key", Peer: model.WGPeer{Endpoint: "PRIVATE-endpoint.example:1234", PresharedKey: "PRIVATE-psk"},
			}, Fallback: model.TargetDirect},
			{ID: "PRIVATE-link", Type: model.ConnLink, Link: "trojan://PRIVATE-password@PRIVATE-remote.example:443"},
			{ID: "PRIVATE-trusttunnel", Type: model.ConnLink, Link: "tt://PRIVATE-credential"},
			{ID: "PRIVATE-awg", Type: model.ConnAmneziaWG, AmneziaWG: "[Interface]\nPrivateKey = PRIVATE-awg-key\nI1 = PRIVATE-cps\n[Peer]\nEndpoint = PRIVATE-awg-endpoint:1234\n"},
			{ID: "PRIVATE-raw-endpoint", Type: model.ConnSingBox, Endpoint: map[string]any{"type": "wireguard", "address": "PRIVATE-raw-address"}},
			{ID: "PRIVATE-unknown", Type: "PRIVATE-unknown-type", Endpoint: map[string]any{"type": "PRIVATE-raw-type"}},
		},
		Groups: []model.Group{
			{Name: "PRIVATE-group", Target: "PRIVATE-main", Entries: []string{"*.Private-store.example. # PRIVATE-comment", "203.0.113.12", "203.0.113.0/24", "PRIVATE-invalid-entry"}, Preset: &model.Preset{ID: "PRIVATE-preset", Version: "PRIVATE-revision", Base: []string{"PRIVATE-base"}, AutoUpdate: true}, NativeRuleSets: []string{"PRIVATE-remote"}},
			{Name: "PRIVATE-geo-group", Target: model.TargetBlock, Countries: []string{"US"}, Categories: []string{"PRIVATE-category"}, Except: true},
		},
		GeoSiteURL: "https://PRIVATE-geosite.example/geosite.dat?token=PRIVATE-geosite-token",
		NativeRuleSets: []model.NativeRuleSet{
			{ID: "PRIVATE-remote", Name: "PRIVATE-resource", Digest: strings.Repeat("a", 64), URL: "https://PRIVATE-source.example/rules.srs?secret=PRIVATE-token"},
		},
		Networks: []model.Network{
			{Name: "PRIVATE-network", CIDR: "192.0.2.0/24", Mode: model.ModeFull, Target: "PRIVATE-spare"},
			{Name: "PRIVATE-invalid-network", CIDR: "PRIVATE-invalid-cidr", Mode: "PRIVATE-invalid-mode"},
		},
		Clients: []model.Client{
			{Name: "PRIVATE-person", MAC: "02:00:00:00:00:01", IP: "192.0.2.9", Mode: model.ModeOff},
			{Name: "PRIVATE-auto-address", MAC: "02:00:00:00:00:02", Mode: model.ModeInherit},
		},
		NDMSPolicy: "PRIVATE-router-policy",
		Filters:    model.Filters{Sources: []model.FilterSource{{ID: "PRIVATE-filter", Name: "PRIVATE-filter-name", URL: "https://PRIVATE-filter.example", Enabled: true}}, Exceptions: []string{"PRIVATE-exception.example"}},
		GeoIP: model.GeoIP{URL: "https://PRIVATE-legacy.example", File: "/opt/PRIVATE-legacy-file", Databases: []model.GeoIPDatabase{
			{ID: "PRIVATE-geo", Name: "PRIVATE-geo-name", URL: "https://PRIVATE-geo.example", File: "/opt/PRIVATE-geo-file", Kind: "PRIVATE-geo-kind", Enabled: true},
		}},
	}
	alias := func(kind, value string) string {
		switch kind + ":" + value {
		case "interface:PRIVATE-guest":
			return "interface-guest"
		case "interface:PRIVATE-tunnel":
			return "interface-tunnel"
		case "interface:PRIVATE-spare-wan":
			return "interface-spare-wan"
		case "interface:PRIVATE-policy-wan":
			return "interface-policy-wan"
		case "connection:PRIVATE-main":
			return "connection-one"
		case "connection:PRIVATE-spare":
			return "connection-two"
		case "host:private-store.example":
			return "host-store"
		case "host:private-resolver.example":
			return "host-resolver"
		case "ip:198.51.100.8":
			return "ip-resolver"
		case "ip:203.0.113.12":
			return "ip-address"
		case "group:PRIVATE-group":
			return "group-store"
		case "native-rule-set:PRIVATE-remote":
			return "asset-one"
		case "network:PRIVATE-network":
			return "network-one"
		case "client:02:00:00:00:00:01":
			return "client-one"
		default:
			return kind + "-alias"
		}
	}
	raw, err := json.Marshal(supportConfig(c, alias))
	if err != nil {
		t.Fatal(err)
	}
	output := string(raw)
	for _, private := range []string{"geosite_url", "confirmed_lans", confirmationDigest, "PRIVATE", "private-store.example", "192.0.2.", "198.51.100.", "203.0.113.", "02:00:00:00:00:", strings.Repeat("a", 64)} {
		if strings.Contains(output, private) {
			t.Errorf("projection exposed private value %q: %s", private, output)
		}
	}
	for _, want := range []string{
		`"additional_interfaces":["interface-guest","interface-tunnel"]`,
		`"additional_wans":["interface-spare-wan","interface-policy-wan"]`,
		`"confirmed_lan_count":1`, `"strict_ingress":true`,
		`"ndms_policy_selected":true`,
		`"restorable":false`, `"mode":"tproxy"`, `"mode":"full"`, `"mode":"off"`,
		`"failure":"strict"`, `"transport":"https"`, `"port":8443`, `"transport":"udp"`, `"transport":"unknown"`,
		`"address":"host-resolver"`, `"address":"ip-resolver"`,
		`"id":"connection-one"`, `"connection":"connection-one"`, `"target":"connection-one"`,
		`"id":"connection-two"`, `"fallback":"connection-two"`, `"target":"connection-two"`,
		`"fallback":"direct"`, `"target":"block"`, `"protocol":"vless"`, `"protocol":"trojan"`,
		`"type":"amneziawg"`, `"protocol":"amneziawg"`, `"protocol":"trusttunnel"`,
		`"id":"group-store"`, `"host":"host-store"`, `"ip":"ip-address"`, `"id":"network-one"`, `"id":"client-one"`,
		`"native_rule_sets":[{"id":"asset-one","kind":"https"}]`, `"native_rule_sets":["asset-one"]`,
		`"auto_update":true`, `"except":true`, `"interval":20`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("projection lost %s: %s", want, output)
		}
	}
	if c.Connections[1].WireGuard.PrivateKey != "PRIVATE-wg-key" || c.Groups[0].Name != "PRIVATE-group" {
		t.Fatal("projection modified the live configuration")
	}
}

func TestSupportConfigAliasesMappedNDMSProfiles(t *testing.T) {
	const scoped, all = "PRIVATE-scoped", "PRIVATE-all"
	c := &model.Config{
		NDMSProfiles: []model.NDMSProfile{{ID: scoped}, {ID: all, AllGroups: true}},
		Groups:       []model.Group{{Name: "PRIVATE-group", Target: model.TargetDirect, NDMSProfiles: []string{scoped}}},
	}
	alias := func(kind, value string) string {
		switch {
		case kind == "ndms-policy" && value == scoped:
			return "ndms-policy-one"
		case kind == "ndms-policy" && value == all:
			return "ndms-policy-two"
		default:
			return kind + "-alias"
		}
	}
	raw, err := json.Marshal(supportConfig(c, alias))
	if err != nil {
		t.Fatal(err)
	}
	output := string(raw)
	if strings.Contains(output, "PRIVATE") {
		t.Fatalf("projection exposed a private value: %s", output)
	}
	for _, want := range []string{
		`"ndms_policy_selected":true`,
		`"ndms_profiles":["ndms-policy-one"]`,
		`"ndms_profiles":[{"all_groups":false,"id":"ndms-policy-one"},{"all_groups":true,"id":"ndms-policy-two"}]`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("projection lost %s: %s", want, output)
		}
	}
}
