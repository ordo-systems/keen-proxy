package model

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestLegacyTrustTunnelBecomesLink(t *testing.T) {
	raw := []byte(`
connections:
  - id: tt
    name: Finland
    type: trusttunnel
    trusttunnel:
      link: "  tt://?exported  "
      binary: /opt/bin/trusttunnel_client
      socks_port: 17100
`)
	var cfg Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	require.NoError(t, dec.Decode(&cfg))
	cfg.Defaults()
	cn := cfg.Connections[0]
	require.Equal(t, ConnLink, cn.Type)
	require.Equal(t, "tt://?exported", cn.Link)
	require.Nil(t, cn.TrustTunnel)
	saved, err := cfg.Marshal()
	require.NoError(t, err)
	text := string(saved)
	for _, gone := range []string{"trusttunnel:", "binary:", "socks_port:", "trusttunnel_client"} {
		require.NotContains(t, text, gone, "saved configuration kept %s", gone)
	}
	require.Contains(t, text, "type: link", "saved configuration lost the link")
	require.Contains(t, text, "tt://?exported", "saved configuration lost the link")
}

func TestLegacyTrustTunnelJSONLoadDropsProcessFields(t *testing.T) {
	var cfg Config
	body := []byte(`{"connections":[{"id":"tt","type":"trusttunnel","trusttunnel":{"link":"tt://?from-api","binary":"/opt/bin/trusttunnel_client","socks_port":17101}}]}`)
	require.NoError(t, json.Unmarshal(body, &cfg))
	cfg.Defaults()
	cn := cfg.Connections[0]
	require.Equal(t, ConnLink, cn.Type)
	require.Equal(t, "tt://?from-api", cn.Link)
	require.Nil(t, cn.TrustTunnel)
}

func TestMixedTrustTunnelPayloadIsNotDropped(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "conflicting links",
			yaml: "connections:\n  - {id: tt, type: trusttunnel, link: 'tt://?one', trusttunnel: {link: 'tt://?two', binary: /opt/bin/trusttunnel_client}}\n",
			want: "conflicts",
		},
		{
			name: "legacy plus wireguard",
			yaml: "connections:\n  - {id: tt, type: trusttunnel, wireguard: {private_key: k, address: [10.0.0.2/32], peer: {endpoint: '192.0.2.1:51820', public_key: p}}, trusttunnel: {link: 'tt://?one'}}\n",
			want: "refusing to drop",
		},
		{
			name: "link type with a different trusttunnel link",
			yaml: "connections:\n  - {id: tt, type: link, link: 'tt://?one', trusttunnel: {link: 'tt://?two'}}\n",
			want: "conflicts",
		},
		{
			name: "empty link beside trusttunnel link",
			yaml: "connections:\n  - {id: tt, type: link, trusttunnel: {link: 'tt://?one'}}\n",
			want: "refusing to choose",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			require.ErrorContains(t, err, tc.want)
		})
	}
}
