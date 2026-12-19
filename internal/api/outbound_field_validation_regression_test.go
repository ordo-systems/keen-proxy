package api

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestOutboundFieldValidationRegression(t *testing.T) {
	type profile struct {
		outbound     string
		subscription string
	}
	check := func(t *testing.T, name, field string, profiles ...profile) {
		t.Helper()
		decode := func() []model.Connection {
			t.Helper()
			connections := make([]model.Connection, 0, len(profiles))
			for _, p := range profiles {
				c := model.Connection{Subscription: p.subscription}
				if err := json.Unmarshal([]byte(p.outbound), &c.Outbound); err != nil {
					t.Fatalf("%s: invalid fixture: %v", name, err)
				}
				connections = append(connections, c)
			}
			return connections
		}
		cfg := &model.Config{Connections: decode()}
		want := decode()
		err := validateProfileFields(cfg)
		if field == "" {
			if err != nil {
				t.Errorf("%s: unexpected field error: %v", name, err)
			}
		} else if message := "invalid connection field format: " + field; err == nil || err.Error() != message {
			t.Errorf("%s: error = %v, want %q", name, err, message)
		}
		if !reflect.DeepEqual(cfg.Connections, want) {
			t.Errorf("%s: validation changed its input: got %#v, want %#v", name, cfg.Connections, want)
		}
	}

	t.Run("required fields", func(t *testing.T) {
		for _, tc := range []struct{ name, outbound, field string }{
			{"server type before absent port and malformed UUID", `{"type":"vless","server":false,"uuid":"bad"}`, "server"},
			{"absent port before malformed UUID", `{"type":"vless","server":"fixture.invalid","uuid":"bad"}`, "server_port"},
			{"present null port", `{"type":"socks","server":"fixture.invalid","server_port":null}`, "server_port"},
			{"UUID format after server fields", `{"type":"vless","server":"fixture.invalid","server_port":443,"uuid":"bad"}`, "uuid"},
			{"case-insensitive UUID format", `{"type":"vless","server":"fixture.invalid","server_port":443,"uuid":"00000000-0000-0000-0000-0ABC00000000"}`, ""},
			{"non-string password", `{"type":"trojan","server":"fixture.invalid","server_port":443,"password":0}`, "password"},
			{"empty password", `{"type":"shadowsocks","server":"fixture.invalid","server_port":443,"password":""}`, "password"},
			{"optional password and deferred port type validation", `{"type":"socks","server":"fixture.invalid","server_port":"not-a-port"}`, ""},
			{"unhandled outbound type", `{"type":"direct"}`, ""},
			{"no raw outbound", `null`, ""},
		} {
			check(t, tc.name, tc.field, profile{outbound: tc.outbound})
		}
	})

	t.Run("feed port fallback", func(t *testing.T) {
		const hoppingOnly = `{"type":"hysteria2","server":"fixture.invalid","server_ports":["443:445","8443:8445"],"password":"fixture-only"}`
		for _, tc := range []struct{ name, outbound, subscription, field string }{
			{"feed member using ranges alone", hoppingOnly, "fixture-feed", ""},
			{"ordinary outbound cannot use ranges alone", hoppingOnly, "", "server_port"},
			{"explicit null cannot fall back", `{"type":"hysteria2","server":"fixture.invalid","server_port":null,"server_ports":"443:445","password":"fixture-only"}`, "fixture-feed", "server_port"},
			{"missing primary and invalid range", `{"type":"hysteria2","server":"fixture.invalid","server_ports":["445:443"]}`, "fixture-feed", "server_port"},
			{"ordinary port wins over invalid range", `{"type":"hysteria2","server":"fixture.invalid","server_port":443,"server_ports":"bad","password":"fixture-only"}`, "fixture-feed", ""},
			{"other feed protocol cannot use ranges alone", `{"type":"trojan","server":"fixture.invalid","server_ports":"443:445","password":"fixture-only"}`, "fixture-feed", "server_port"},
			{"feed still requires server", `{"type":"hysteria2","server_ports":"443:445","password":"fixture-only"}`, "fixture-feed", "server"},
			{"feed still requires password", `{"type":"hysteria2","server":"fixture.invalid","server_ports":"443:445"}`, "fixture-feed", "password"},
		} {
			check(t, tc.name, tc.field, profile{outbound: tc.outbound, subscription: tc.subscription})
		}
	})

	t.Run("connection order", func(t *testing.T) {
		valid := profile{outbound: `{"type":"socks","server":"fixture.invalid","server_port":1080}`}
		missingPassword := profile{outbound: `{"type":"trojan","server":"fixture.invalid","server_port":443}`}
		missingServer := profile{outbound: `{"type":"vless"}`}
		check(t, "password error is first", "password", valid, missingPassword, missingServer)
		check(t, "server error is first after reordering", "server", valid, missingServer, missingPassword)
	})
}
