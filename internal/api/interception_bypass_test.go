package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInterceptionBypassFakeIPConflict(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const body = `{"intercept":{"mode":"tproxy"},"groups":[{"name":"Office","target":"direct","fake_ip":true,"entries":["office.test"]}],"interception_bypass":[{"name":"Office","enabled":true,"sources":["192.168.7.10"],"destinations":["198.18.25.0/24"],"protocols":["tcp"]}]}`
	for method, path := range map[string]string{"POST": "/api/config/validate", "PUT": "/api/config"} {
		w := do(t, h, method, path, body, "secret", lan)
		assert.Equal(t, http.StatusUnprocessableEntity, w.Code, "%s: expected FakeIP conflict, body %s", method, w.Body)
		assert.Nil(t, d.applied, "%s: expected FakeIP conflict not to apply", method)
		assert.Contains(t, w.Body.String(), "reserved FakeIP range", "%s: expected FakeIP conflict", method)
	}
}

func TestPutInterceptionBypass(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const body = `{"lan":{"interface":"br0"},"interception_bypass":[{"name":"Office","enabled":true,"interface":"br0","sources":["192.168.7.10"],"destinations":["203.0.113.8"],"protocols":["tcp","udp"]}]}`
	for _, invalid := range []string{
		strings.Replace(body, `"interface":"br0","sources"`, `"interface":"br+","sources"`, 1),
		strings.Replace(body, `"192.168.7.10"`, "", 1),
		strings.Replace(body, "203.0.113.8", "::1", 1),
		strings.Replace(body, "203.0.113.8", "203.0.113.8/24", 1),
		strings.Replace(body, "tcp", "icmp", 1),
		strings.Replace(body, `"tcp","udp"`, "", 1),
		strings.Replace(body, `"203.0.113.8"`, strings.Repeat(`"203.0.113.8",`, 512)+`"203.0.113.9"`, 1),
	} {
		w := do(t, h, "PUT", "/api/config", invalid, "secret", lan)
		require.Equal(t, http.StatusUnprocessableEntity, w.Code, "expected rejection before Apply: %s", w.Body)
		require.Nil(t, d.applied, "expected rejection before Apply: %s", w.Body)
		require.Contains(t, w.Body.String(), "interception_bypass", "expected rejection before Apply")
	}
	w := do(t, h, "PUT", "/api/config", body, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "exception did not round-trip: %s", w.Body)
	require.NotNil(t, d.applied, "exception did not round-trip: %s", w.Body)
	require.Len(t, d.applied.InterceptionBypass, 1, "exception did not round-trip: %s", w.Body)
	require.Contains(t, w.Body.String(), "203.0.113.8", "exception did not round-trip")
}
