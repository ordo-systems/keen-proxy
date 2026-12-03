package compile

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"

	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

const compileAWGProfile = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32, 2001:db8::2/128\nDNS = 9.9.9.9\nMTU = 1280\nJc = 3\nJmin = 50\nJmax = 100\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\nH1 = 100-110\nH2 = 200\nH3 = 300\nH4 = 400\nI1 = <b 0xAbCd><r 12>\nHeaderProtectionKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nContentPaddingAddition = 0-10\nRandomTrailers = true\nDisableCookies = true\nRekeyAfterTime = 100-120\nRekeyTimeout = 3-7\nRejectAfterTime = 150-180\nKeepaliveTimeout = 5-15\nMaxHandshakeAttempts = 15-20\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nPresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = [2001:db8::1]:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25-35\n"

func TestAmneziaWGCompilerPreservesConsumerValues(t *testing.T) {
	c := &model.Config{Connections: []model.Connection{{ID: "awg-stable", Type: model.ConnAmneziaWG, AmneziaWG: compileAWGProfile}}}
	out, err := connections(c, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.outbounds) != 0 || len(out.endpoints) != 1 {
		t.Fatalf("incorrect endpoint placement: %#v", out)
	}
	if out.hosts["awg-stable"] != "2001:db8::1" || len(out.servers) != 0 {
		t.Fatalf("IPv6 peer must be tracked without an IPv4 bypass: %#v", out)
	}
	raw, err := json.Marshal(map[string]any{"endpoints": out.endpoints})
	if err != nil {
		t.Fatal(err)
	}
	options, err := sjson.UnmarshalExtendedContext[option.Options](engine.Context(context.Background()), raw)
	if err != nil {
		t.Fatalf("consumer rejected endpoint: %v", err)
	}
	if len(options.Endpoints) != 1 || options.Endpoints[0].Tag != "awg-stable" {
		t.Fatal("stable tag lost")
	}
	wg := options.Endpoints[0].Options.(*option.WireGuardEndpointOptions)
	if wg.Jc != 3 || wg.S4 != 12 || string(wg.H1) != "100-110" || wg.I1 != "<b 0xAbCd><r 12>" || string(wg.ContentPaddingAddition) != "0-10" || !wg.RandomTrailers || !wg.DisableCookies || wg.HeaderProtectionKey == "" || string(wg.RekeyAfterTime) != "100-120" || string(wg.RekeyTimeout) != "3-7" || string(wg.RejectAfterTime) != "150-180" || string(wg.KeepaliveTimeout) != "5-15" || string(wg.MaxHandshakeAttempts) != "15-20" {
		t.Fatalf("consumer lost AWG values: %#v", wg)
	}
	if wg.MTU != 1280 || len(wg.Address) != 2 || len(wg.Peers) != 1 || wg.Peers[0].PreSharedKey == "" || len(wg.Peers[0].AllowedIPs) != 2 || string(wg.Peers[0].PersistentKeepaliveInterval) != "25-35" {
		t.Fatalf("consumer lost WG values: %#v", wg)
	}
	if strings.Contains(string(raw), "9.9.9.9") || strings.Contains(string(raw), "[Interface]") {
		t.Fatal("profile metadata/text leaked into endpoint")
	}
	if c.Connections[0].AmneziaWG != compileAWGProfile {
		t.Fatal("compiler mutated profile")
	}
}

func TestTunnelRuntimeLimitsWireGuardReceiveBatch(t *testing.T) {
	for _, c := range []model.Connection{
		{ID: "awg", Type: model.ConnAmneziaWG, AmneziaWG: compileAWGProfile},
		{ID: "wg", Type: model.ConnSingBox, Endpoint: map[string]any{"type": "wireguard"}},
	} {
		cfg := &model.Config{Connections: []model.Connection{c}}
		cfg.Defaults()
		out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		options, err := sjson.UnmarshalExtendedContext[option.Options](engine.Context(context.Background()), out.SingBox)
		if err != nil {
			t.Fatalf("%s: engine rejected configuration: %v", c.ID, err)
		}
		if options.LX == nil || options.LX.WG == nil || options.LX.WG.Buffers == nil ||
			options.LX.WG.Buffers.ReadDatagramCount == nil || *options.LX.WG.Buffers.ReadDatagramCount != 32 {
			t.Fatalf("%s: engine did not receive the 32-datagram limit", c.ID)
		}
	}
}

func TestAmneziaWGCompilerRejectsInvalidProfile(t *testing.T) {
	for _, profile := range []string{"", strings.Replace(compileAWGProfile, "Jc = 3", "Jc = -1", 1), compileAWGProfile + "[Peer]\n", strings.Replace(compileAWGProfile, "MTU = 1280", "PostUp = PRIVATE-hook", 1)} {
		_, err := connections(&model.Config{Connections: []model.Connection{{ID: "bad-awg", Type: model.ConnAmneziaWG, AmneziaWG: profile}}}, false)
		if err == nil || !strings.Contains(err.Error(), `connection "bad-awg"`) {
			t.Fatalf("invalid connection error: %v", err)
		}
		if strings.Contains(err.Error(), "PRIVATE-hook") {
			t.Fatal("error leaked profile")
		}
	}
}

func TestAmneziaWGCompilerCollectsHostnameAndIPv4(t *testing.T) {
	for _, host := range []string{"vpn.example", "203.0.113.9"} {
		profile := strings.Replace(compileAWGProfile, "[2001:db8::1]", host, 1)
		out, err := connections(&model.Config{Connections: []model.Connection{{ID: "awg", Type: model.ConnAmneziaWG, AmneziaWG: profile}}}, false)
		if err != nil {
			t.Fatal(err)
		}
		if out.hosts["awg"] != host {
			t.Fatal("hostname not collected")
		}
		if host == "203.0.113.9" && (len(out.servers) != 1 || out.servers[0].String() != host) {
			t.Fatal("IPv4 bypass not collected")
		}
	}
}

func TestConnectionDetourCompilation(t *testing.T) {
	const uuid = "11111111-2222-4444-8888-555555555555"
	const carrierHost, linkHost, rawHost, legacyHost = "203.0.113.80", "198.51.100.80", "198.51.100.81", "192.0.2.80"
	for _, tc := range []struct {
		name     string
		disabled bool
		extra    bool // another selector already requires block
	}{
		{name: "active carrier"},
		{name: "disabled carrier", disabled: true},
		{name: "shared block", disabled: true, extra: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &model.Config{Connections: []model.Connection{
				{ID: "edge-link", Type: model.ConnLink, Link: "vless://" + uuid + "@" + linkHost + ":443?security=tls&sni=edge.example", Detour: "carrier", Fallback: model.TargetDirect},
				{ID: "edge-raw", Type: model.ConnSingBox, Detour: "carrier", Outbound: obj{
					"type": "vless", "server": rawHost, "server_port": 443, "uuid": uuid,
					"tls": obj{"enabled": true, "server_name": "edge.example"},
				}},
				{ID: "carrier", Type: model.ConnAmneziaWG, Disabled: tc.disabled, Fallback: model.TargetDirect,
					AmneziaWG: strings.Replace(compileAWGProfile, "[2001:db8::1]", carrierHost, 1)},
				{ID: "raw-relay", Type: model.ConnSingBox, Outbound: obj{
					"type": "vless", "server": legacyHost, "server_port": 443, "uuid": uuid, "detour": "carrier",
				}},
			}}
			if tc.extra {
				cfg.Subscriptions = []model.Subscription{{ID: "offline-feed", Mode: model.SubscriptionAuto, URL: "https://example.com/feed", Disabled: true}}
				cfg.Connections = append(cfg.Connections, model.Connection{ID: "offline", Type: model.ConnLink, Link: "socks5://192.0.2.1:1080", Subscription: "offline-feed"})
			}
			cfg.Defaults()
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			out, err := Compile(Input{Config: cfg})
			if err != nil {
				t.Fatal(err)
			}
			validation, err := ConnectionValidationConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			wantTag, wantBlock, wantEndpoints := "carrier", 0, 1
			if tc.disabled {
				wantTag, wantBlock, wantEndpoints = model.TargetBlock, 1, 0
			}
			check := func(raw []byte) obj {
				t.Helper()
				var doc obj
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatal(err)
				}
				for _, id := range []string{"edge-link", "edge-raw"} {
					child := outboundByTag(t, doc, id)
					if child["detour"] != wantTag || child["tls"].(obj)["server_name"] != "edge.example" {
						t.Fatalf("%s: detour or TLS server_name changed: %v", id, child)
					}
				}
				if relay := outboundByTag(t, doc, "raw-relay"); relay["detour"] != "carrier" {
					t.Fatalf("legacy raw relay changed: %v", relay)
				}
				if tc.extra {
					if sub := outboundByTag(t, doc, "subscription-offline-feed"); sub["default"] != model.TargetBlock {
						t.Fatalf("disabled subscription selector changed: %v", sub)
					}
					if relay := outboundByTag(t, doc, "offline"); !slices.Equal(relay["outbounds"].([]any), []any{"failover-offline"}) {
						t.Fatalf("disabled subscription member relay changed: %v", relay)
					}
				}
				count := 0
				for _, value := range doc["outbounds"].([]any) {
					if ob := value.(obj); ob["tag"] == model.TargetBlock {
						if ob["type"] != "block" {
							t.Fatalf("unexpected block tag: %v", ob)
						}
						count++
					}
				}
				if count != wantBlock {
					t.Fatalf("block outbounds = %d, want %d", count, wantBlock)
				}
				endpoints, _ := doc["endpoints"].([]any)
				if len(endpoints) != wantEndpoints || len(endpoints) != 0 &&
					(endpoints[0].(obj)["tag"] != "carrier" || endpoints[0].(obj)["type"] != "wireguard") {
					t.Fatalf("unexpected endpoints: %v", endpoints)
				}
				if tc.disabled {
					if relay := outboundByTag(t, doc, "carrier"); !slices.Equal(relay["outbounds"].([]any), []any{"failover-carrier"}) {
						t.Fatalf("legacy disabled relay changed: %v", relay)
					}
					if carrier := outboundByTag(t, doc, "failover-carrier"); carrier["default"] != model.TargetDirect {
						t.Fatalf("AWG fallback changed: %v", carrier)
					}
				}
				return doc
			}
			doc := check(out.SingBox)
			check(validation)
			if tc.disabled {
				// No native AWG constructor is needed for this dependency check.
				if err := engine.Validate(t.Context(), validation); err != nil {
					t.Fatalf("engine rejected connection validation config: %v", err)
				}
			}
			for id, host := range map[string]string{"edge-link": linkHost, "edge-raw": rawHost, "raw-relay": legacyHost, "carrier": carrierHost} {
				wantBypass := id == "raw-relay" || id == "carrier" && !tc.disabled
				wantHost := host
				if id == "carrier" && tc.disabled {
					wantHost = ""
				}
				if slices.Contains(out.Plan.Bypass, netip.PrefixFrom(netip.MustParseAddr(host), 32)) != wantBypass || out.ServerHosts[id] != wantHost {
					t.Fatalf("%s: unexpected bypass or server inventory: %v, %v", id, out.Plan.Bypass, out.ServerHosts)
				}
			}
			if child := outboundByTag(t, doc, "failover-edge-link"); !slices.Equal(child["outbounds"].([]any), []any{"edge-link", model.TargetDirect}) {
				t.Fatalf("VLESS fallback changed: %v", child)
			}
			if _, mutated := cfg.Connections[1].Outbound["detour"]; mutated {
				t.Fatal("compiler modified the source raw profile")
			}
		})
	}
}
