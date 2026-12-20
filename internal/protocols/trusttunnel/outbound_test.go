package trusttunnel

import (
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func endpointLink(fields map[byte][]byte, repeated map[byte][][]byte) string {
	var e encoder
	for tag, val := range fields {
		e.field(uint64(tag), val)
	}
	for tag, values := range repeated {
		for _, val := range values {
			e.field(uint64(tag), val)
		}
	}
	return e.link()
}

func mustOutbound(t *testing.T, link string) map[string]any {
	t.Helper()
	out, err := ParseOutbound(link)
	require.NoError(t, err)
	return out
}

func tlsOf(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	tlsOpts, ok := out["tls"].(map[string]any)
	require.True(t, ok, "tls = %#v", out["tls"])
	return tlsOpts
}

func TestParseOutboundPreservesVerificationSNIAndEndpointIP(t *testing.T) {
	cert := selfSigned(t)
	link := endpointLink(map[byte][]byte{
		0x01: []byte("vpn.example.com"),
		0x03: []byte("vpn.example.com"),
		0x05: []byte("premium"),
		0x06: []byte("s3cret"),
		0x08: cert,
	}, map[byte][][]byte{0x02: {[]byte("203.0.113.50:443"), []byte("[2001:db8::1]:443")}})

	out := mustOutbound(t, link)
	assert.Equal(t, "trusttunnel", out["type"])
	assert.Equal(t, "203.0.113.50", out["server"])
	assert.Equal(t, 443, out["server_port"])
	assert.NotContains(t, out, "quic", "HTTP/2 link set quic")
	tlsOpts := tlsOf(t, out)
	assert.Equal(t, true, tlsOpts["enabled"])
	assert.Equal(t, "vpn.example.com", tlsOpts["server_name"])
	assert.NotContains(t, tlsOpts, "insecure", "verification was disabled without skip_verification")
	pemText, _ := tlsOpts["certificate"].(string)
	block, _ := pem.Decode([]byte(pemText))
	require.NotNil(t, block, "supplied certificate was not preserved: %q", pemText)
	assert.Len(t, block.Bytes, len(cert), "supplied certificate was not preserved")
	utls, _ := tlsOpts["utls"].(map[string]any)
	assert.Equal(t, true, utls["enabled"])
	assert.Equal(t, "chrome", utls["fingerprint"])
}

func TestParseOutboundMapsAntiDPIAndExplicitSkip(t *testing.T) {
	link := endpointLink(map[byte][]byte{
		0x01: []byte("vpn.example.com"),
		0x02: []byte("vpn.example.com:8443"),
		0x03: []byte("front.example"),
		0x05: []byte("user"),
		0x06: []byte("pass"),
		0x07: []byte{1},
		0x0A: []byte{1},
	}, nil)
	out := mustOutbound(t, link)
	assert.Equal(t, "vpn.example.com", out["server"])
	assert.Equal(t, 8443, out["server_port"])
	tlsOpts := tlsOf(t, out)
	assert.Equal(t, true, tlsOpts["insecure"], "skip_verification was not preserved")
	assert.Equal(t, true, tlsOpts["fragment"], "anti_dpi was not mapped to tls.fragment")
	assert.Equal(t, "front.example", tlsOpts["server_name"])
}

func TestParseOutboundHTTP3(t *testing.T) {
	link := endpointLink(map[byte][]byte{
		0x01: []byte("vpn.example.com"),
		0x02: []byte("203.0.113.8:443"),
		0x05: []byte("user"),
		0x06: []byte("pass"),
		0x09: []byte{2},
	}, nil)
	out, err := ParseOutbound(link)
	if quicAllowed() {
		require.NoError(t, err)
		assert.Equal(t, true, out["quic"])
		assert.NotContains(t, tlsOf(t, out), "utls", "HTTP/3 outbound enabled uTLS")
		return
	}
	require.ErrorContains(t, err, "HTTP/3")
}

func TestParseOutboundRejectsUnrepresentableOptions(t *testing.T) {
	base := map[byte][]byte{
		0x01: []byte("vpn.example.com"),
		0x02: []byte("203.0.113.8:443"),
		0x05: []byte("user"),
		0x06: []byte("pass"),
		0x0C: []byte("Finland"),
	}
	cases := []struct {
		name string
		add  map[byte][]byte
		want string
	}{
		{name: "client random", add: map[byte][]byte{0x0B: []byte("aa")}, want: "client_random_prefix"},
		{name: "auth key", add: map[byte][]byte{0x0F: []byte("bb")}, want: "client_random_auth_key"},
		{name: "subscription", add: map[byte][]byte{0x0E: []byte("https://sub.example/cfg")}, want: "subscription"},
		{name: "unknown protocol", add: map[byte][]byte{0x09: []byte{3}}, want: "protocol 3"},
		{name: "anti-dpi http3", add: map[byte][]byte{0x09: []byte{2}, 0x0A: []byte{1}}, want: "anti_dpi"},
		{name: "custom SNI identity", add: map[byte][]byte{0x03: []byte("front.example")}, want: "verification"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[byte][]byte{}
			for tag, val := range base {
				fields[tag] = val
			}
			for tag, val := range tc.add {
				fields[tag] = val
			}
			if tc.name == "anti-dpi http3" && !quicAllowed() {
				tc.want = "HTTP/3"
			}
			link := endpointLink(fields, nil)
			_, err := ParseOutbound(link)
			require.ErrorContains(t, err, tc.want)
			out, name, err := ParseOutboundWithName(link)
			assert.Nil(t, out)
			assert.Empty(t, name)
			assert.Error(t, err)
		})
	}
}

func TestParseOutboundRejectsAmbiguousAddresses(t *testing.T) {
	fields := map[byte][]byte{0x01: []byte("vpn.example.com"), 0x05: []byte("user"), 0x06: []byte("pass")}
	_, err := ParseOutbound(endpointLink(fields, map[byte][][]byte{0x02: {[]byte("203.0.113.1:443"), []byte("203.0.113.2:8443")}}))
	require.ErrorContains(t, err, "ports")
	_, err = ParseOutbound(endpointLink(fields, map[byte][][]byte{0x02: {[]byte("a.example:443"), []byte("b.example:443")}}))
	require.ErrorContains(t, err, "hostnames")
}

func TestParseOutboundRejectsUnparseableCertificate(t *testing.T) {
	link := endpointLink(map[byte][]byte{
		0x01: []byte("vpn.example.com"),
		0x02: []byte("203.0.113.8:443"),
		0x05: []byte("user"),
		0x06: []byte("pass"),
		0x08: []byte{0x30, 0x03, 0x01, 0x01, 0xff},
	}, nil)
	_, err := ParseOutbound(link)
	require.ErrorContains(t, err, "certificate")
}

func TestParseOutboundKeepsVerificationWhenIPv6IsDisabled(t *testing.T) {
	link := endpointLink(map[byte][]byte{
		0x01: []byte("vpn.example.com"),
		0x02: []byte("203.0.113.9:443"),
		0x04: []byte{0},
		0x05: []byte("user"),
		0x06: []byte("pass"),
		0x0C: []byte("name"),
		0x0D: []byte{0x01, 'a'},
	}, nil)
	out := mustOutbound(t, link)
	tlsOpts := tlsOf(t, out)
	assert.NotContains(t, tlsOpts, "insecure", "has_ipv6 false disabled certificate verification")
	assert.NotContains(t, out, "domain_resolver", "has_ipv6 false invented a domain_resolver the core config does not have")
	assert.Equal(t, "203.0.113.9", out["server"])
}
