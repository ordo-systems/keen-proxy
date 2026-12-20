package daemon_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/api"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

func TestJournalLevelHTTPRequiresToken(t *testing.T) {
	dir := t.TempDir()
	d := daemon.NewJournalTestDaemon(t, dir, "info")
	h := (&api.Server{D: d, Token: "test-token"}).Handler()
	draft := d.Config()
	draft.System.LogLevel = "silent"
	body, err := json.Marshal(draft)
	if err != nil {
		t.Fatal(err)
	}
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
	if w.Code != http.StatusForbidden || json.Unmarshal(w.Body.Bytes(), &refusal) != nil ||
		refusal.Code != "panel_token_required" || d.Config().System.LogLevel != "info" {
		t.Fatalf("tokenless Apply: %d %s", w.Code, w.Body)
	}
	path := filepath.Join(dir, "audit.jsonl")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rows := bytes.Split(bytes.TrimSpace(before), []byte("\n"))
	var event journal.Entry
	if err := json.Unmarshal(rows[len(rows)-1], &event); err != nil || event.Actor != "user" ||
		event.Action != "Configuration rejected" || event.Result != "error" || !strings.Contains(event.Details, daemon.ErrPanelAccess.Error()) {
		t.Fatalf("missing rejection in audit file: %+v (%v)", event, err)
	}
	if w := put(true); w.Code != http.StatusOK || d.Config().System.LogLevel != "silent" {
		t.Fatalf("authenticated retry: %d %s", w.Code, w.Body)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("silent Apply changed the audit file: %s (%v)", after, err)
	}
	events := d.Journal(journal.Audit).Find(journal.Query{Text: "Apply configuration"}, nil).Entries
	if len(events) == 0 || events[0].ID <= event.ID || events[0].Result != "ok" {
		t.Fatalf("successful retry missing from live audit: %+v", events)
	}
}
