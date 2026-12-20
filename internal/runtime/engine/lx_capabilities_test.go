package engine

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/protocols/links"
)

func TestValidateParsedXHTTPAndEncryption(t *testing.T) {
	o, err := links.Parse("vless://11111111-2222-3333-4444-555555555555@203.0.113.1:443?type=xhttp&security=tls&sni=www.example.com&fp=chrome&encryption=" +
		"mlkem768x25519plus.native.0rtt.aMVnCpOnew7ZP35GkyCEsK90FCNRjSyacboJFaSlMBM" +
		"&mode=packet-up&path=/xhttp%3Fed%3D2048&host=www.example.com&xPaddingBytes=100-1000")
	require.NoError(t, err)
	require.Equal(t, "mlkem768x25519plus.native.0rtt.aMVnCpOnew7ZP35GkyCEsK90FCNRjSyacboJFaSlMBM", o["encryption"])
	require.NoError(t, Validate(context.Background(), outboundConfig(t, o)))
}

func TestValidateRejectsUnsupportedVLESSEncryption(t *testing.T) {
	raw := []byte(`{"log":{"disabled":true},"outbounds":[{"type":"vless","tag":"v","server":"203.0.113.1","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","encryption":"mlkem768x25519plus.nope.0rtt.aMVnCpOnew7ZP35GkyCEsK90FCNRjSyacboJFaSlMBM"}]}`)
	err := Validate(context.Background(), raw)
	require.ErrorContains(t, err, "encryption", "unsupported VLESS encryption")
}

func TestValidateRejectsUnknownXHTTPMode(t *testing.T) {
	raw := []byte(`{"log":{"disabled":true},"outbounds":[{"type":"vless","tag":"v","server":"203.0.113.1","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","transport":{"type":"xhttp","mode":"nope"}}]}`)
	err := Validate(context.Background(), raw)
	require.ErrorContains(t, err, "mode", "unknown xhttp mode")
}

func TestValidateREALITYKeyShare(t *testing.T) {
	valid := []byte(`{"log":{"disabled":true},"outbounds":[{"type":"vless","tag":"v","server":"203.0.113.1","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":{"enabled":true,"server_name":"www.example.com","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"aMVnCpOnew7ZP35GkyCEsK90FCNRjSyacboJFaSlMBM","short_id":"ab","key_share":"hybrid"},"fragment":true,"record_fragment":false}}]}`)
	require.NoError(t, Validate(context.Background(), valid))
	invalid := []byte(`{"log":{"disabled":true},"outbounds":[{"type":"vless","tag":"v","server":"203.0.113.1","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":{"enabled":true,"server_name":"www.example.com","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"aMVnCpOnew7ZP35GkyCEsK90FCNRjSyacboJFaSlMBM","short_id":"ab","key_share":"classic"}}}]}`)
	err := Validate(context.Background(), invalid)
	require.ErrorContains(t, err, "key_share", "classic key_share")
}

func TestValidateTrustTunnelHTTP3FailsClosedWithoutQUIC(t *testing.T) {
	h2 := []byte(`{"log":{"disabled":true},"outbounds":[{"type":"trusttunnel","tag":"tt","server":"203.0.113.1","server_port":443,"username":"user","password":"secret","tls":{"enabled":true,"server_name":"vpn.example.com"}}]}`)
	require.NoError(t, Validate(context.Background(), h2))
	h3 := []byte(`{"log":{"disabled":true},"outbounds":[{"type":"trusttunnel","tag":"tt","server":"203.0.113.1","server_port":443,"username":"user","password":"secret","quic":true,"tls":{"enabled":true,"server_name":"vpn.example.com"}}]}`)
	err := Validate(context.Background(), h3)
	if quicIncluded {
		require.NoError(t, err)
		return
	}
	require.ErrorContains(t, err, "with_quic", "lite accepted or hid QUIC trusttunnel")
	require.ErrorContains(t, err, "HTTP/3", "lite accepted or hid QUIC trusttunnel")
}

func TestValidateXHTTPOverHTTP3FailsClosedWithoutQUIC(t *testing.T) {
	raw := []byte(`{"log":{"disabled":true},"outbounds":[{"type":"vless","tag":"v","server":"203.0.113.1","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":{"enabled":true,"server_name":"www.example.com","alpn":["h3"]},"transport":{"type":"xhttp","mode":"packet-up"}}]}`)
	err := Validate(context.Background(), raw)
	if quicIncluded {
		require.NoError(t, err)
		return
	}
	require.ErrorContains(t, err, "with_quic", "lite accepted or hid XHTTP HTTP/3")
}

func outboundConfig(t *testing.T, outbound map[string]any) []byte {
	t.Helper()
	outbound["tag"] = "node"
	raw, err := json.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"outbounds": []any{outbound},
	})
	require.NoError(t, err)
	return raw
}
