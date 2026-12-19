package compile

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestSingBoxRenderingRegression(t *testing.T) {
	marshal := func(t *testing.T, v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	checkJSON := func(t *testing.T, name string, value any, literal string) {
		t.Helper()
		raw := marshal(t, value)
		var got, want any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(literal), &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %s; want %s", name, raw, literal)
		}
	}
	boundNetwork := []policy{{
		source: netip.MustParsePrefix("192.0.2.0/24"), mode: model.ModeFull, target: model.TargetDirect,
		directSource: model.DirectSource{IPv4: "198.51.100.10"},
	}}

	t.Run("scoped fake IP blocks before ordinary and bound source rules", func(t *testing.T) {
		c := &model.Config{
			Intercept:    model.Intercept{Mode: model.InterceptTProxy, TCPPort: 15400, UDPPort: 15401},
			OpenWrtScope: &model.OpenWrtScope{Group: "Scoped"},
			Groups: []model.Group{
				{Name: "Blocked", Target: model.TargetBlock, Entries: []string{"ads.example"}},
				{Name: "Scoped", Target: "relay", Entries: []string{"scope.example", "203.0.113.0/24"}},
				{Name: "Database", Target: model.TargetDirect, Countries: []string{"US", "CA"}, Categories: []string{"CATALOG"}},
			},
		}
		scope := &compiledOpenWrtScope{
			target: "relay", domains: []string{"scope.example"},
			plan: netfilter.OpenWrtScopePlan{Ingress: "br-work", TCPPort: 10594, ReplyMark: 513,
				Destinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
		}
		conns := connOut{
			outbounds: []obj{{"type": "socks", "tag": "relay", "server": "198.51.100.42", "server_port": 1080}},
			endpoints: []obj{{"type": "tailscale", "tag": "other"}, {"type": "wireguard", "tag": "fixture-wg"}},
		}
		classes := []clientSourceClass{{tag: "clients-off", sources: []string{"192.0.2.12/32"}}}
		render := func() (obj, geoCodes) {
			return singBox(c, "fixture-sets", "fixture-native", boundNetwork, classes, []string{"192.0.2.13/32"},
				conns, nil, nil, newDirectRouting(c, nil, nil), scope, []string{"scope.example"}, true)
		}
		got, geo := render()
		checkJSON(t, "inbounds", got["inbounds"], `[
			{"type":"redirect","tag":"tcp-in","listen":"0.0.0.0","listen_port":15400},
			{"type":"tproxy","tag":"udp-in","listen":"0.0.0.0","listen_port":15401,"network":"udp","udp_mapping":"address_and_port_dependent"},
			{"type":"tproxy","tag":"openwrt-scoped-tcp-in","listen":"0.0.0.0","listen_port":10594,"network":"tcp","bind_interface":"br-work","routing_mark":513}
		]`)
		checkJSON(t, "route", got["route"], `{
			"final":"direct",
			"rules":[
				{"inbound":["tcp-in","udp-in","openwrt-scoped-tcp-in"],"domain_regex":".+","action":"resolve","server":"keenproxy-real","strategy":"ipv4_only","disable_cache":true},
				{"type":"logical","mode":"and","rules":[{"inbound":["tcp-in","udp-in","openwrt-scoped-tcp-in"]},{"domain_regex":".+","invert":true}],"action":"sniff"},
				{"type":"logical","mode":"and","rules":[{"inbound":["openwrt-scoped-tcp-in"]},{"rule_set":["group-0"]}],"action":"reject"},
				{"type":"logical","mode":"and","rules":[{"inbound":["openwrt-scoped-tcp-in"]},{"domain_suffix":["scope.example"]},{"ip_cidr":["203.0.113.0/24"]}],"outbound":"relay"},
				{"inbound":["openwrt-scoped-tcp-in"],"action":"reject"},
				{"ip_is_private":true,"outbound":"direct"},
				{"rule_set":["group-0"],"action":"reject"},
				{"source_ip_cidr":["192.0.2.13/32"],"action":"reject"},
				{"rule_set":["clients-off"],"outbound":"direct"},
				{"source_ip_cidr":["192.0.2.0/24"],"outbound":"direct-source-198.51.100.10_"}
			],
			"rule_set":[
				{"type":"inline","tag":"clients-off","rules":[{"source_ip_cidr":["192.0.2.12/32"]}]},
				{"type":"inline","tag":"group-0","rules":[{"domain_suffix":["ads.example"]}]},
				{"type":"local","format":"source","tag":"geoip-us","path":"fixture-sets/geoip-us.json"},
				{"type":"local","format":"source","tag":"geoip-ca","path":"fixture-sets/geoip-ca.json"},
				{"type":"local","format":"source","tag":"geocat-catalog","path":"fixture-sets/geocat-catalog.json"}
			]
		}`)
		checkJSON(t, "dns", got["dns"], `{"final":"keenproxy-local","servers":[
			{"type":"local","tag":"keenproxy-local"},
			{"type":"keenproxy-real-dns","tag":"keenproxy-real"},
			{"type":"keenproxy-fakeip","tag":"keenproxy-mapping","names":["scope.example"]}
		]}`)
		checkJSON(t, "endpoints", got["endpoints"], `[{"type":"tailscale","tag":"other"},{"type":"wireguard","tag":"fixture-wg"}]`)
		checkJSON(t, "outbounds", got["outbounds"], `[
			{"type":"direct","tag":"direct"},
			{"type":"socks","tag":"relay","server":"198.51.100.42","server_port":1080},
			{"type":"direct","tag":"direct-source-198.51.100.10_","inet4_bind_address":"198.51.100.10"}
		]`)
		checkJSON(t, "lx", got["lx"], `{"wg":{"buffers":{"read_datagram_count":32}}}`)
		if !slices.Equal(geo.countries, []string{"CA", "US"}) || !slices.Equal(geo.categories, []string{"CATALOG"}) {
			t.Errorf("database files requested = %+v; want CA, US and CATALOG", geo)
		}
		again, _ := render()
		if !bytes.Equal(marshal(t, got), marshal(t, again)) {
			t.Error("independent renders produced different byte sequences")
		}
	})

	t.Run("ordinary UDP does not gain binding or endpoint options", func(t *testing.T) {
		c := &model.Config{Intercept: model.Intercept{Mode: model.InterceptTProxy, TCPPort: 15400, UDPPort: 15401}}
		got, _ := singBox(c, "", "", nil, nil, nil, connOut{}, nil, nil, newDirectRouting(c, nil, nil), nil, nil, false)
		checkJSON(t, "ordinary UDP configuration", got, `{
			"log":{"level":"warn","timestamp":true},
			"inbounds":[
				{"type":"redirect","tag":"tcp-in","listen":"0.0.0.0","listen_port":15400},
				{"type":"tproxy","tag":"udp-in","listen":"0.0.0.0","listen_port":15401,"network":"udp"}
			],
			"outbounds":[{"type":"direct","tag":"direct"}],
			"route":{"final":"direct","rules":[
				{"inbound":["tcp-in","udp-in"],"action":"sniff"},
				{"ip_is_private":true,"outbound":"direct"}
			]}
		}`)
	})

	t.Run("TCP binding does not gain UDP mapping or WireGuard tuning", func(t *testing.T) {
		c := &model.Config{Intercept: model.Intercept{Mode: model.InterceptRedirect, TCPPort: 15400, UDPPort: 15401}}
		classes := []clientSourceClass{{tag: "clients-off", filename: "clients-off.json"}}
		conns := connOut{endpoints: []obj{{"type": "tailscale", "tag": "other"}}}
		got, _ := singBox(c, "fixture-sets", "", boundNetwork, classes, nil, conns, nil, nil, newDirectRouting(c, nil, nil), nil, nil, false)
		checkJSON(t, "TCP-only configuration", got, `{
			"log":{"level":"warn","timestamp":true},
			"inbounds":[{"type":"redirect","tag":"tcp-in","listen":"0.0.0.0","listen_port":15400}],
			"endpoints":[{"type":"tailscale","tag":"other"}],
			"outbounds":[
				{"type":"direct","tag":"direct"},
				{"type":"direct","tag":"direct-source-198.51.100.10_","inet4_bind_address":"198.51.100.10"}
			],
			"route":{"final":"direct","rules":[
				{"inbound":["tcp-in"],"action":"sniff"},
				{"ip_is_private":true,"outbound":"direct"},
				{"rule_set":["clients-off"],"outbound":"direct"},
				{"source_ip_cidr":["192.0.2.0/24"],"outbound":"direct-source-198.51.100.10_"}
			],"rule_set":[{"type":"local","format":"source","tag":"clients-off","path":"fixture-sets/clients-off.json"}]}
		}`)
	})
}
