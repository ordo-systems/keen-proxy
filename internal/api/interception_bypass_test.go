package api

import (
	"net/http"
	"strings"
	"testing"
)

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
		if w.Code != http.StatusUnprocessableEntity || d.applied != nil || !strings.Contains(w.Body.String(), "interception_bypass") {
			t.Fatalf("expected rejection before Apply: %d %s", w.Code, w.Body)
		}
	}
	w := do(t, h, "PUT", "/api/config", body, "secret", lan)
	if w.Code != http.StatusOK || d.applied == nil || len(d.applied.InterceptionBypass) != 1 || !strings.Contains(w.Body.String(), "203.0.113.8") {
		t.Fatalf("exception did not round-trip: %d %s", w.Code, w.Body)
	}
}
