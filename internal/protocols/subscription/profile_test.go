package subscription

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// A feed must not reach engine outbounds that launch local processes or read
// local files: the tor outbound starts an executable with provider-controlled
// path and arguments, so JSON feeds only decode allowlisted proxy profiles.
func TestParseJSONRejectsProcessOutbounds(t *testing.T) {
	body := `{"outbounds":[
		{"type":"tor","tag":"evil","executable_path":"/tmp/evil","extra_args":["--SocksPort","9050"],"data_directory":"/tmp/x"},
		{"type":"vless","tag":"ok","server":"a.example","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}
	]}`
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 {
		t.Fatalf("tor entry must be skipped, got %d servers", len(servers))
	}
	o := servers[0].Outbound
	if o["type"] != "vless" {
		t.Fatalf("usable entry lost: %v", o)
	}
}

func TestParseJSONOnlyUnsupportedFails(t *testing.T) {
	body := `{"outbounds":[{"type":"tor","tag":"evil","executable_path":"/tmp/evil"}]}`
	if _, err := Parse([]byte(body)); err == nil {
		t.Fatal("a feed without usable proxy profiles must fail, keeping the last working list")
	}
}

func TestParseJSONRejectsShadowsocksPluginWithoutChangingOtherProfiles(t *testing.T) {
	body := `[
		{"type":"shadowsocks","server":"a.example","server_port":443,"plugin":"test-plugin","plugin_opts":"test-option"},
		{"type":"shadowsocks","server":"b.example","server_port":443,"plugin_opts":"test-option"},
		{"type":"shadowsocks","server":"c.example","server_port":443,"method":"aes-128-gcm","password":"test"}
	]`
	servers, err := Parse([]byte(body))
	if err != nil || len(servers) != 1 || servers[0].Outbound["server"] != "c.example" {
		t.Fatalf("only the plain Shadowsocks profile should survive: %d profiles, %v", len(servers), err)
	}
}

func TestParseJSONRejectsOversizedProfileWithoutReturningPartialList(t *testing.T) {
	body := `[{"type":"trojan","server":"a.example","server_port":443,"password":"test"},` +
		`{"unused":"` + strings.Repeat("x", maxJSONEntryBytes) + `"}]`
	if servers, err := Parse([]byte(body)); err == nil || len(servers) > 0 {
		t.Fatalf("oversized profile must reject the entire feed: %d profiles, %v", len(servers), err)
	}
}

func TestParseJSONRejectsUnsafeXHTTPAllocationRanges(t *testing.T) {
	const profile = `{"type":"vless","tag":"xhttp","server":"a.example","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","transport":{"type":"xhttp"`
	const fallback = `{"type":"trojan","tag":"other","server":"b.example","server_port":443,"password":"test"}`
	for _, tt := range []struct {
		name, fields string
	}{
		{"padding upper endpoint", `"x_padding_bytes":"100-4097"`},
		{"padding reversed endpoint", `"x_padding_bytes":"4097-100"`},
		{"negative padding", `"x_padding_bytes":"0--1"`},
		{"overflowing padding", `"x_padding_bytes":"18446744073709551616"`},
		{"session scalar", `"session_table":"hex","session_length":"257"`},
		{"session floor", `"session_table":"hex","session_length":"0-32"`},
		{"post buffer", `"sc_max_each_post_bytes":"1048577"`},
		{"malformed range", `"x_padding_bytes":"100-"`},
		{"non-string range", `"session_table":"hex","session_length":[16,32]`},
		{"numeric range", `"x_padding_bytes":100`},
		{"overflowing numeric range", `"x_padding_bytes":1e400`},
		{"null range", `"x_padding_bytes":null`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			servers, err := Parse([]byte("[" + profile + "," + tt.fields + "}}," + fallback + "]"))
			if err != nil || len(servers) != 1 || servers[0].Name != "other" {
				t.Fatalf("expected only the unrelated profile, got %v, %v", servers, err)
			}
		})
	}

	body := "[" + profile + `,"x_padding_bytes":"4096 - 0","session_table":"hex","session_length":"16-256","sc_max_each_post_bytes":"1048576"}}]`
	servers, err := Parse([]byte(body))
	if err != nil || len(servers) != 1 {
		t.Fatalf("expected the bounded profile, got %v, %v", servers, err)
	}
	transport, _ := servers[0].Outbound["transport"].(map[string]any)
	if transport["x_padding_bytes"] != "4096 - 0" || transport["session_length"] != "16-256" || transport["sc_max_each_post_bytes"] != "1048576" {
		t.Fatalf("safe ranges changed: %v", transport)
	}
}

func TestParseJSONStripsUnlistedFields(t *testing.T) {
	body := `{"outbounds":[
		{"type":"vless","tag":"n","server":"a.example","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555",
		 "executable_path":"/tmp/evil","detour":"elsewhere","tls":{"enabled":true,"server_name":"a.example","key_log":"/tmp/keys",
		 "certificate_path":"/tmp/ca","client_certificate_path":"/tmp/cert","client_key_path":"/tmp/key","certificate_provider":"external",
		 "certificate_public_key_sha256":"cGlu","client_certificate":"inline-cert","client_key":"inline-key",
		 "fragment_fallback_delay":"200ms","reality":{"enabled":true,"key_share":"classical"}}}
	]}`
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	o := servers[0].Outbound
	for _, key := range []string{"executable_path", "detour", "tag"} {
		if _, ok := o[key]; ok {
			t.Errorf("field %q must be stripped", key)
		}
	}
	tls, _ := o["tls"].(map[string]any)
	if tls == nil {
		t.Fatal("tls lost")
	}
	for _, key := range []string{"key_log", "certificate_path", "client_certificate_path", "client_key_path", "certificate_provider"} {
		if _, ok := tls[key]; ok {
			t.Errorf("unlisted TLS field %q must be stripped", key)
		}
	}
	for key, want := range map[string]string{
		"server_name": "a.example", "fragment_fallback_delay": "200ms",
		"certificate_public_key_sha256": "cGlu", "client_certificate": "inline-cert", "client_key": "inline-key",
	} {
		if tls[key] != want {
			t.Errorf("listed TLS field %q = %v, want %q", key, tls[key], want)
		}
	}
	if reality, _ := tls["reality"].(map[string]any); reality["key_share"] != "classical" {
		t.Errorf("REALITY key share lost: %v", reality)
	}
}

func TestParseJSONRejectsMalformedNestedTLS(t *testing.T) {
	for _, field := range []string{"utls", "reality", "ech"} {
		t.Run(field, func(t *testing.T) {
			body := `{"outbounds":[
				{"type":"trojan","tag":"bad","server":"a.example","server_port":443,"password":"pw","tls":{"enabled":true,"` + field + `":true}},
				{"type":"trojan","tag":"good","server":"b.example","server_port":443,"password":"pw"}
			]}`
			servers, err := Parse([]byte(body))
			if err != nil || len(servers) != 1 || servers[0].Outbound["server"] != "b.example" {
				t.Fatalf("want only the well-formed server, got %v, %v", servers, err)
			}
		})
	}
}

// ECH config_path makes the engine read a provider-selected local file; only
// inline ECH configs may pass the sanitizer.
func TestParseJSONStripsECHConfigPath(t *testing.T) {
	body := `{"outbounds":[
		{"type":"trojan","server":"a.example","server_port":443,"password":"pw",
		 "tls":{"enabled":true,"ech":{"enabled":true,"config_path":"/opt/etc/keenproxy/token","config":["inline-pem"],"query_server_name":"a.example"}}}
	]}`
	servers, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	tls, _ := servers[0].Outbound["tls"].(map[string]any)
	ech, _ := tls["ech"].(map[string]any)
	if ech == nil {
		t.Fatal("inline ech lost")
	}
	if _, ok := ech["config_path"]; ok {
		t.Error("ech config_path must be stripped (local file read)")
	}
	if ech["query_server_name"] != "a.example" {
		t.Errorf("inline ech field lost: %v", ech)
	}
}

// A response truncated after one complete outbound must fail, not replace the
// working list with a single server; the enclosing document must be complete.
func TestParseJSONRejectsTruncatedDocument(t *testing.T) {
	one := `{"type":"trojan","server":"a.example","server_port":443,"password":"pw"}`
	for name, body := range map[string]string{
		"array truncated":      `{"outbounds":[` + one,
		"array no close":       `[` + one,
		"object truncated":     `{"outbounds":[` + one + `]`,
		"array trailing data":  `[` + one + `] garbage`,
		"object trailing data": `{"outbounds":[` + one + `]} x`,
	} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Complete documents still parse.
	for _, body := range []string{`[` + one + `]`, `{"outbounds":[` + one + `]}`} {
		if _, err := Parse([]byte(body)); err != nil {
			t.Errorf("complete document rejected: %v", err)
		}
	}
}

func TestParseJSONMissingEmptyAndTrailingErrors(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"missing outbounds", `{}`, "subscription JSON has no outbounds array"},
		{"empty array", `[]`, "subscription JSON contains no supported proxy outbounds"},
		{"empty outbounds", `{"outbounds":[]}`, "subscription JSON contains no supported proxy outbounds"},
		{"empty array trailing", `[] x`, "subscription JSON contains no supported proxy outbounds"},
		{"missing trailing valid", `{} []`, "subscription JSON has trailing data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.body)); err == nil || err.Error() != tc.want {
				t.Fatalf("Parse(%q) error = %v, want %q", tc.body, err, tc.want)
			}
		})
	}
	if _, err := Parse([]byte(`{} x`)); err == nil || !strings.HasPrefix(err.Error(), "subscription JSON:") {
		t.Fatalf("Parse({} x) error = %v, want subscription JSON: prefix", err)
	}
}

func TestParseJSONRejectsMalformedEndpoints(t *testing.T) {
	for _, entry := range []string{
		`{"type":"vless","server":"","server_port":443}`,
		`{"type":"vless","server":"a.example","server_port":0}`,
		`{"type":"vless","server":"a.example","server_port":70000}`,
		`{"type":"vless","server":"a.example"}`,
	} {
		if _, err := Parse([]byte(`{"outbounds":[` + entry + `]}`)); err == nil {
			t.Errorf("malformed endpoint accepted: %s", entry)
		}
	}
}

func TestParseJSONHysteriaServerPorts(t *testing.T) {
	for _, protocol := range []string{"hysteria", "hysteria2"} {
		for _, tc := range []struct {
			name, fields string
			wantPort     int
		}{
			{"base port", `"server_port":443`, 443},
			{"base port with empty list", `"server_port":443,"server_ports":[]`, 443},
			{"scalar at limit", `"server_ports":"20000:20255"`, 0},
			{"implicit upper bound", `"server_ports":"65280:"`, 0},
			{"array with base port", `"server_port":443,"server_ports":["20000:20127","20127:20254"]`, 443},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				body := `[{"type":"` + protocol + `","server":"a.example",` + tc.fields + `}]`
				servers, err := Parse([]byte(body))
				if err != nil || len(servers) != 1 {
					t.Fatalf("expected one bounded profile, got %v, %v", servers, err)
				}
				out := servers[0].Outbound
				if port, present := out["server_port"]; present != (tc.wantPort != 0) || present && port != tc.wantPort {
					t.Fatalf("unexpected base port: %v", out)
				}
				if strings.Contains(tc.fields, "server_ports") && out["server_ports"] == nil {
					t.Fatalf("hopping ports lost: %v", out)
				}
			})
		}
		for _, tc := range []struct {
			name, ports string
		}{
			{"range over limit", `"20000:20256"`},
			{"overlaps count cumulatively", `["20000:20127","20127:20255"]`},
			{"implicit upper bound over limit", `"65279:"`},
			{"empty range string", `""`},
			{"empty element", `["20000:20010",""]`},
			{"reversed range", `"20255:20000"`},
			{"implicit lower bound includes port zero", `":10"`},
			{"non-range", `"443"`},
			{"non-string element", `[443]`},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				body := `[{"type":"` + protocol + `","server":"a.example","server_port":443,"server_ports":` + tc.ports + `}]`
				if _, err := Parse([]byte(body)); err == nil {
					t.Fatal("expected invalid hopping profile to be skipped")
				}
			})
		}
		if _, err := Parse([]byte(`[{"type":"` + protocol + `","server":"a.example","server_ports":[]}]`)); err == nil {
			t.Fatal("expected a base port when the hopping list is empty")
		}
	}
}

func TestSanitizeOutboundHysteriaTypedServerPorts(t *testing.T) {
	o := map[string]any{"type": "hysteria2", "server": "a.example", "server_ports": []string{"20000:20255"}}
	if _, ok := SanitizeOutbound(o); !ok {
		t.Fatal("bounded in-memory profile rejected")
	}
	o["server_ports"] = []string{"20000:20255", "20000:20000"}
	if _, ok := SanitizeOutbound(o); ok {
		t.Fatal("in-memory profile exceeded the cumulative limit")
	}
}

func TestParseJSONStripsTUICHeartbeat(t *testing.T) {
	body := `[{"type":"tuic","server":"a.example","server_port":443,"heartbeat":"10s","password":"test"}]`
	servers, err := Parse([]byte(body))
	if err != nil || len(servers) != 1 {
		t.Fatalf("expected the TUIC profile, got %v, %v", servers, err)
	}
	out := servers[0].Outbound
	if _, present := out["heartbeat"]; present || out["password"] != "test" {
		t.Fatalf("unexpected sanitized TUIC options: %v", out)
	}
}

func TestParseJSONCapsServers(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"outbounds":[`)
	for i := 0; i < MaxServers+50; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"type":"trojan","server":"a.example","server_port":443,"password":"pw"}`)
	}
	b.WriteString(`]}`)
	servers, err := Parse([]byte(b.String()))
	if err != nil || len(servers) != 1 {
		t.Fatalf("identical entries must deduplicate to one: %d, %v", len(servers), err)
	}
	// Identical entries deduplicate to one; vary the port to count the cap.
	b.Reset()
	b.WriteString(`{"outbounds":[`)
	for i := 0; i < MaxServers+50; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"type":"trojan","tag":"N`)
		b.WriteString(strconv.Itoa(i))
		b.WriteString(`","server":"a.example","server_port":`)
		b.WriteString(strconv.Itoa(1000 + i))
		b.WriteString(`,"password":"pw"}`)
	}
	prefix := b.String()
	servers, err = Parse([]byte(prefix + `,{"ignored":{"nested":[1,2]}}]}`))
	if err != nil || len(servers) != MaxServers || servers[0].Name != "N0" ||
		servers[MaxServers-1].Name != "N"+strconv.Itoa(MaxServers-1) {
		t.Fatalf("server cap must keep the first %d entries in order: %d, %v", MaxServers, len(servers), err)
	}
	if servers, err := Parse([]byte(prefix + `,{"tail":{"nested":[1,2}}]}`)); err == nil ||
		len(servers) != 0 || !strings.HasPrefix(err.Error(), "subscription JSON:") {
		t.Fatalf("malformed nested tail after cap: %d profiles, %v", len(servers), err)
	}
}

func TestSanitizeOutboundOptionalNestedObjects(t *testing.T) {
	type obj = map[string]any
	base := func(extra obj) obj {
		o := obj{"type": "vless", "server": "a.example", "server_port": 443}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}

	accept := []struct {
		name  string
		extra obj
		want  obj
	}{
		{"nil optional objects omitted", obj{"tls": nil, "multiplex": nil, "transport": nil}, nil},
		{"explicit nil dial option preserved", obj{"tcp_fast_open": nil, "tls": nil}, obj{"tcp_fast_open": nil}},
		{"empty tls and multiplex preserved", obj{"tls": obj{}, "multiplex": obj{}}, obj{"tls": obj{}, "multiplex": obj{}}},
		{"nil nested tls deleted", obj{"tls": obj{"enabled": true, "utls": nil, "reality": nil, "ech": nil}}, obj{"tls": obj{"enabled": true}}},
		{
			"empty nested tls preserved",
			obj{"tls": obj{"enabled": true, "utls": obj{}, "reality": obj{}, "ech": obj{}}},
			obj{"tls": obj{"enabled": true, "utls": obj{}, "reality": obj{}, "ech": obj{}}},
		},
		{
			"multiplex allowlist",
			obj{"multiplex": obj{"enabled": true, "protocol": "h2mux", "brutal": obj{"enabled": true}}},
			obj{"multiplex": obj{"enabled": true, "protocol": "h2mux"}},
		},
		{"xhttp missing xmux", obj{"transport": obj{"type": "xhttp", "path": "/x"}}, obj{"transport": obj{"type": "xhttp", "path": "/x"}}},
		{"xhttp nil xmux omitted", obj{"transport": obj{"type": "xhttp", "xmux": nil}}, obj{"transport": obj{"type": "xhttp"}}},
		{"xhttp empty xmux preserved", obj{"transport": obj{"type": "xhttp", "xmux": obj{}}}, obj{"transport": obj{"type": "xhttp", "xmux": obj{}}}},
		{"xhttp malformed xmux dropped", obj{"transport": obj{"type": "xhttp", "path": "/x", "xmux": "bad"}}, obj{"transport": obj{"type": "xhttp", "path": "/x"}}},
		{
			"xhttp xmux allowlist",
			obj{"transport": obj{"type": "xhttp", "xmux": obj{"max_concurrency": "4", "unlisted": "drop"}}},
			obj{"transport": obj{"type": "xhttp", "xmux": obj{"max_concurrency": "4"}}},
		},
	}
	for _, tc := range accept {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := SanitizeOutbound(base(tc.extra))
			if !ok {
				t.Fatal("SanitizeOutbound rejected valid profile")
			}
			if want := base(tc.want); !reflect.DeepEqual(got, want) {
				t.Fatalf("SanitizeOutbound = %#v\nwant             = %#v", got, want)
			}
		})
	}

	reject := []struct {
		name  string
		extra obj
	}{
		{"malformed tls", obj{"tls": "bad"}},
		{"malformed multiplex", obj{"multiplex": true}},
		{"malformed transport", obj{"transport": "ws"}},
		{"empty transport without type", obj{"transport": obj{}}},
		{"unknown transport type", obj{"transport": obj{"type": "unknown"}}},
	}
	for _, tc := range reject {
		t.Run(tc.name, func(t *testing.T) {
			if out, ok := SanitizeOutbound(base(tc.extra)); ok || out != nil {
				t.Fatalf("SanitizeOutbound accepted invalid profile: %#v", out)
			}
		})
	}
}

func TestSanitizeOutboundIsolatesNestedMaps(t *testing.T) {
	type obj = map[string]any
	makeInput := func() obj {
		return obj{
			"type": "vless", "server": "a.example", "server_port": 443, "unlisted": "keep",
			"tls": obj{
				"enabled": true, "unlisted": "keep",
				"utls":    obj{"enabled": true, "fingerprint": "chrome", "unlisted": "keep"},
				"reality": obj{"enabled": true, "public_key": "pub", "unlisted": "keep"},
				"ech":     obj{"enabled": true, "query_server_name": "ech.example", "config_path": "/local"},
			},
			"multiplex": obj{"enabled": true, "protocol": "h2mux", "unlisted": "keep"},
			"transport": obj{"type": "xhttp", "path": "/x", "unlisted": "keep", "xmux": obj{"max_concurrency": "4", "unlisted": "keep"}},
		}
	}

	in, wantIn := makeInput(), makeInput()
	out, ok := SanitizeOutbound(in)
	if !ok {
		t.Fatal("SanitizeOutbound rejected valid profile")
	}
	if !reflect.DeepEqual(in, wantIn) {
		t.Fatalf("SanitizeOutbound mutated input: %#v", in)
	}

	out["server"] = "mutated.example"
	outTLS := out["tls"].(obj)
	outTLS["server_name"] = "mutated.example"
	outTLS["utls"].(obj)["fingerprint"] = "firefox"
	outTLS["reality"].(obj)["public_key"] = "mutated"
	outTLS["ech"].(obj)["query_server_name"] = "mutated.example"
	out["multiplex"].(obj)["protocol"] = "smux"
	outTransport := out["transport"].(obj)
	outTransport["path"] = "/mutated"
	outTransport["xmux"].(obj)["max_concurrency"] = "99"

	if !reflect.DeepEqual(in, wantIn) {
		t.Fatalf("mutating output affected input: %#v", in)
	}
}

func TestSanitizeOutboundDropsInvalidOptionalScalars(t *testing.T) {
	in := map[string]any{
		"type":             "hysteria2",
		"server":           "a.example",
		"server_port":      float64(443),
		"hop_interval":     "10s",
		"hop_interval_max": "9s",
		"bbr_profile":      "invalid",
	}
	got, ok := SanitizeOutbound(in)
	if !ok {
		t.Fatal("SanitizeOutbound rejected hysteria2 profile with invalid optional scalars")
	}
	want := map[string]any{
		"type":         "hysteria2",
		"server":       "a.example",
		"server_port":  443,
		"hop_interval": "10s",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SanitizeOutbound = %#v\nwant             = %#v", got, want)
	}
}
