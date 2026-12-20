package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/require"
)

func (f *fakeDaemon) Domains() daemon.DomainStatus { return daemon.DomainStatus{} }
func (f *fakeDaemon) RefreshDomains(ctx context.Context, names []string, preview bool) (daemon.DomainStatus, error) {
	return daemon.DomainStatus{}, nil
}
func TestDomainEndpoints(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	for _, p := range []string{"/api/domains", "/api/domains/resolve"} {
		method := "GET"
		if p != "/api/domains" {
			method = "POST"
		}
		require.Equal(t, http.StatusUnauthorized, do(t, h, method, p, `{"names":["example.com"]}`, "", lan).Code, "no auth %s", p)
	}
	w := do(t, h, "GET", "/api/domains", "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	for _, body := range []string{`{}`, `{"names":["203.0.113.1"]}`, `{"names":["a.test"],"unknown":true}`} {
		w := do(t, h, "POST", "/api/domains/resolve", body, "secret", lan)
		require.Equal(t, http.StatusBadRequest, w.Code, body)
	}
	w = do(t, h, "POST", "/api/domains/resolve", `{"names":["example.com"],"preview":true}`, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}
