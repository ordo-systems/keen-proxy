package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestAmneziaImportPreview(t *testing.T) {
	s, d := newServer()
	before, _ := json.Marshal(d.cfg)
	key := "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	conf := "[Interface]\nPrivateKey = " + key + "\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = " + key + "\nEndpoint = never-resolve.invalid:51820\n"
	last, _ := json.Marshal(map[string]string{"config": conf})
	envelope, _ := json.Marshal(map[string]any{"format_version": 1, "hostName": "never-resolve.invalid", "userName": "ssh-user-secret", "password": "ssh-pass-secret", "containers": []any{map[string]any{"container": "amnezia-awg2", "awg": map[string]any{"last_config": string(last)}}}})
	body, _ := json.Marshal(map[string]string{"uri": "vpn://" + base64.RawURLEncoding.EncodeToString(envelope)})
	h := s.Handler()
	w := do(t, h, "POST", "/api/amnezia/import", string(body), "", lan)
	require.Equal(t, http.StatusUnauthorized, w.Code, "unauthenticated")
	w = do(t, h, "POST", "/api/amnezia/import", string(body), "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "response=%s", w.Body.String())
	var result struct {
		Profiles []model.Connection `json:"profiles"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	require.Len(t, result.Profiles, 1, "incorrect preview candidate")
	require.Equal(t, conf, result.Profiles[0].AmneziaWG, "incorrect preview candidate")
	require.Empty(t, result.Profiles[0].ID, "incorrect preview candidate")
	require.NotContains(t, w.Body.String(), "ssh-", "envelope leaked")
	require.NotContains(t, w.Body.String(), "vpn://", "envelope leaked")
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "secret response must not be cached")
	after, _ := json.Marshal(d.cfg)
	require.Nil(t, d.applied, "preview modified daemon config")
	require.Equal(t, string(before), string(after), "preview modified daemon config")
}

func TestAmneziaImportErrors(t *testing.T) {
	s, _ := newServer()
	for _, body := range []string{`{}`, `null`, `{"uri":7}`, `{"uri":"vpn://!!!"}`, `{"uri":"vpn://e30","extra":true}`, `{"uri":"vpn://e30"} {}`, `{"uri":"` + strings.Repeat("A", (2<<20)+1) + `"}`} {
		w := do(t, s.Handler(), "POST", "/api/amnezia/import", body, "secret", lan)
		require.Equal(t, http.StatusBadRequest, w.Code)
		var response map[string]string
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
		require.Equal(t, "amnezia_invalid_profile", response["error"])
	}
}

func TestAmneziaImportStableClassificationErrors(t *testing.T) {
	for _, tc := range []struct{ payload, code string }{
		{`{"api_key":"service-secret","containers":[]}`, "amnezia_service_profile"},
		{`{"userName":"root","password":"ssh-secret"}`, "amnezia_admin_profile"},
		{`{"containers":[]}`, "amnezia_unsupported_profile"},
		{`{"format_version":2}`, "amnezia_format_version"},
	} {
		s, _ := newServer()
		body, _ := json.Marshal(map[string]string{"uri": "vpn://" + base64.RawURLEncoding.EncodeToString([]byte(tc.payload))})
		w := do(t, s.Handler(), "POST", "/api/amnezia/import", string(body), "secret", lan)
		require.Equal(t, http.StatusBadRequest, w.Code, "unexpected response: %s", w.Body.String())
		require.Equal(t, `{"error":"`+tc.code+`"}`, strings.TrimSpace(w.Body.String()), "unexpected response: %d %s", w.Code, w.Body.String())
	}
}
