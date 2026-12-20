package model

import (
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRouterCarrierInterfaceIdentity(t *testing.T) {
	limit := strings.Repeat("r", 15)
	for _, tt := range []struct {
		name string
		edit func(*Connection)
		want string
	}{
		{name: "plain", want: "wg-router"},
		{name: "nil"},
		{name: "disabled", edit: func(c *Connection) { c.Disabled = true }, want: "wg-router"},
		{name: "wrong_kind", edit: func(c *Connection) { c.Type = ConnLink }},
		{name: "endpoint_present", edit: func(c *Connection) { c.Endpoint = map[string]any{} }},
		{name: "has_detour", edit: func(c *Connection) { c.Detour = "other" }},
		{name: "has_subscription", edit: func(c *Connection) { c.Subscription = "feed" }},
		{name: "extra_field", edit: func(c *Connection) { c.Outbound["label"] = "fixture" }},
		{name: "wrong_outbound_type", edit: func(c *Connection) { c.Outbound["type"] = "socks" }},
		{name: "missing_name", edit: func(c *Connection) {
			delete(c.Outbound, "bind_interface")
			c.Outbound["label"] = "fixture"
		}},
		{name: "nonstring_name", edit: func(c *Connection) { c.Outbound["bind_interface"] = false }},
		{name: "blank_name", edit: func(c *Connection) { c.Outbound["bind_interface"] = " \t" }},
		{name: "nul_name", edit: func(c *Connection) { c.Outbound["bind_interface"] = "wg\x00" }},
		{name: "name_at_limit", edit: func(c *Connection) { c.Outbound["bind_interface"] = limit }, want: limit},
		{name: "name_over_limit", edit: func(c *Connection) { c.Outbound["bind_interface"] = limit + "r" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var carrier *Connection
			if tt.name != "nil" {
				c := testRouterCarrier()
				carrier = &c
			}
			if tt.edit != nil {
				tt.edit(carrier)
			}
			var before *Connection
			if carrier != nil {
				c := *carrier
				c.Outbound, c.Endpoint = maps.Clone(c.Outbound), maps.Clone(c.Endpoint)
				before = &c
			}
			assert.Equal(t, tt.want, carrier.RouterCarrierInterface(), "carrier interface")
			assert.Equal(t, before, carrier, "carrier changed")
		})
	}
}
