package trusttunnel

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// encoder builds links using the TrustTunnel export format.
type encoder struct{ b []byte }

func (e *encoder) varint(v uint64) {
	switch {
	case v < 1<<6:
		e.b = append(e.b, byte(v))
	case v < 1<<14:
		e.b = append(e.b, 0x40|byte(v>>8), byte(v))
	default:
		e.b = append(e.b, 0x80|byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func (e *encoder) field(tag uint64, val []byte) {
	e.varint(tag)
	e.varint(uint64(len(val)))
	e.b = append(e.b, val...)
}

func (e *encoder) link() string { return "tt://?" + base64.RawURLEncoding.EncodeToString(e.b) }

func selfSigned(t *testing.T) []byte {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vpn.example.com"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

func TestParseLink(t *testing.T) {
	cert := selfSigned(t)
	var dns encoder
	for _, s := range []string{"8.8.8.8", "tls://1.1.1.1"} {
		dns.varint(uint64(len(s)))
		dns.b = append(dns.b, s...)
	}
	var e encoder
	e.field(0x00, []byte{2})
	e.field(0x01, []byte("vpn.example.com"))
	e.field(0x02, []byte("1.2.3.4:443"))
	e.field(0x02, []byte("[2001:db8::1]:443"))
	e.field(0x04, []byte{0})
	e.field(0x05, []byte("premium"))
	e.field(0x06, []byte(`s3cret"Pass`))
	e.field(0x08, append(append([]byte{}, cert...), cert...)) // Two-certificate chain.
	e.field(0x09, []byte{2})
	e.field(0x0C, []byte("\u0424\u0438\u043d\u043b\u044f\u043d\u0434\u0438\u044f"))
	e.field(0x0D, dns.b)
	e.field(0x3F, []byte("unknown field is skipped"))

	ep, err := ParseLink(e.link())
	require.NoError(t, err)
	assert.Equal(t, "vpn.example.com", ep.Hostname)
	assert.Len(t, ep.Addresses, 2)
	assert.False(t, ep.HasIPv6)
	assert.True(t, ep.HTTP3)
	assert.Equal(t, "premium", ep.Username)
	assert.Equal(t, `s3cret"Pass`, ep.Password)
	assert.Equal(t, "\u0424\u0438\u043d\u043b\u044f\u043d\u0434\u0438\u044f", ep.Name)
	assert.Len(t, ep.DNSUpstreams, 2)
	assert.Equal(t, 2, strings.Count(ep.CertificatePEM, "BEGIN CERTIFICATE"), "expected 2 PEM certificates")
	block, _ := pem.Decode([]byte(ep.CertificatePEM))
	require.NotNil(t, block, "cannot decode PEM")
	_, err = x509.ParseCertificate(block.Bytes)
	assert.NoError(t, err, "cannot parse PEM")
}

func TestParseLinkErrors(t *testing.T) {
	var noPass encoder
	noPass.field(0x01, []byte("h"))
	noPass.field(0x02, []byte("1.2.3.4:443"))
	noPass.field(0x05, []byte("u"))
	var future encoder
	future.field(0x00, []byte{9})
	var sub encoder
	sub.field(0x0E, []byte("https://sub.example/cfg"))
	var noHost encoder
	noHost.field(0x05, []byte("u"))
	var noAddr encoder
	noAddr.field(0x01, []byte("h"))
	for link, want := range map[string]string{
		"vless://x":   "tt://?",
		"tt://?***":   "base64",
		noPass.link(): "password",
		future.link(): "newer",
		sub.link():    "subscription",
		noHost.link(): "hostname",
		noAddr.link(): "addresses",
		"tt://?AQ":    "truncated",
	} {
		_, err := ParseLink(link)
		assert.ErrorContains(t, err, want, "link %s", link)
	}
}
