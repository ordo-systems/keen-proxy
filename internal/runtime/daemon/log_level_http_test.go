package daemon_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/api"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/require"
)

func TestJournalLevelHTTPRequiresToken(t *testing.T) {
	dir := t.TempDir()
	d := daemon.NewJournalTestDaemon(t, dir, "info")
	h := (&api.Server{D: d, Token: "test-token"}).Handler()
	draft := d.Config()
	draft.System.LogLevel = "silent"
	body, err := json.Marshal(draft)
	require.NoError(t, err)
	put := func(auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPut, "http://192.168.7.1:8086/api/config", bytes.NewReader(body))
		r.RemoteAddr = "192.168.7.88:5000"
		r.Header.Set("Content-Type", "application/json")
		if auth {
			r.Header.Set("Authorization", "Bearer test-token")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := put(false)
	var refusal struct{ Code string }
	require.Equal(t, http.StatusForbidden, w.Code, "tokenless Apply: %d %s", w.Code, w.Body)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &refusal), "tokenless Apply: %d %s", w.Code, w.Body)
	require.Equal(t, "panel_token_required", refusal.Code, "tokenless Apply: %d %s", w.Code, w.Body)
	require.Equal(t, "info", d.Config().System.LogLevel, "tokenless Apply: %d %s", w.Code, w.Body)
	d.Journal(journal.Audit).Flush()
	path := filepath.Join(dir, "audit.jsonl")
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	rows := bytes.Split(bytes.TrimSpace(before), []byte("\n"))
	var event journal.Entry
	require.NoError(t, json.Unmarshal(rows[len(rows)-1], &event), "missing rejection in audit file: %+v", event)
	require.Equal(t, "user", event.Actor, "missing rejection in audit file: %+v", event)
	require.Equal(t, "Configuration rejected", event.Action, "missing rejection in audit file: %+v", event)
	require.Equal(t, "error", event.Result, "missing rejection in audit file: %+v", event)
	require.Contains(t, event.Details, daemon.ErrPanelAccess.Error(), "missing rejection in audit file: %+v", event)
	w = put(true)
	require.Equal(t, http.StatusOK, w.Code, "authenticated retry: %d %s", w.Code, w.Body)
	require.Equal(t, "silent", d.Config().System.LogLevel, "authenticated retry: %d %s", w.Code, w.Body)
	d.Journal(journal.Audit).Flush()
	after, err := os.ReadFile(path)
	require.NoError(t, err, "silent Apply changed the audit file: %s", after)
	require.Equal(t, before, after, "silent Apply changed the audit file: %s", after)
	events := d.Journal(journal.Audit).Find(journal.Query{Text: "Apply configuration"}, nil).Entries
	require.NotEmpty(t, events, "successful retry missing from live audit: %+v", events)
	require.Greater(t, events[0].ID, event.ID, "successful retry missing from live audit: %+v", events)
	require.Equal(t, "ok", events[0].Result, "successful retry missing from live audit: %+v", events)
}
