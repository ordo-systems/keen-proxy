package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/journal"
)

const (
	maxJournalStreams   = 8 // Shared by all journal kinds on the panel.
	journalWriteTimeout = 5 * time.Second
)

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) auditLogin(r *http.Request, result, details string) {
	if j := s.D.Journal(journal.Audit); j != nil {
		j.Add(journal.Entry{Actor: "user", Action: "Panel login", Target: "auth", Result: result, Details: details + ", " + clientIP(r)})
	}
}

func (s *Server) journalOf(w http.ResponseWriter, r *http.Request) (journal.Kind, *journal.Journal, bool) {
	k := journal.Kind(r.PathValue("kind"))
	if !slices.Contains(journal.Kinds, k) {
		writeError(w, http.StatusNotFound, "unknown journal")
		return "", nil, false
	}
	j := s.D.Journal(k)
	if j == nil {
		writeError(w, http.StatusServiceUnavailable, "journal unavailable")
		return "", nil, false
	}
	return k, j, true
}

// Only the authenticated panel receives volatile client names.
type panelEntry struct {
	journal.Entry
	ClientName string `json:"client_name,omitempty"`
}

// journalPage returns newest-first entries with q, before, limit, and
// field-name filters such as outbound or level.
func (s *Server) journalPage(w http.ResponseWriter, r *http.Request) {
	k, j, ok := s.journalOf(w, r)
	if !ok {
		return
	}
	v := r.URL.Query()
	q := journal.Query{Text: v.Get("q"), Filters: map[string]string{}}
	q.HideQUICCancel = k == journal.System && v.Get("hide_quic_cancel") == "1"
	q.Before, _ = strconv.ParseUint(v.Get("before"), 10, 64)
	q.Limit, _ = strconv.Atoi(v.Get("limit"))
	for _, f := range journal.Fields[k] {
		if x := v.Get(f); x != "" {
			q.Filters[f] = x
		}
	}
	page := j.Find(q, journal.Fields[k])
	w.Header().Set("Cache-Control", "no-store")
	entries := make([]panelEntry, len(page.Entries))
	for i, entry := range page.Entries {
		entries[i] = panelEntry{entry, entry.ClientName}
	}
	writeJSON(w, http.StatusOK, struct {
		journal.Page
		Entries []panelEntry `json:"entries"`
	}{page, entries})
}

// journalStream delivers new journal entries as server-sent events.
func (s *Server) journalStream(w http.ResponseWriter, r *http.Request) {
	_, j, ok := s.journalOf(w, r)
	if !ok {
		return
	}
	for {
		active := s.journalStreams.Load()
		if active >= maxJournalStreams {
			writeError(w, http.StatusServiceUnavailable, "too many journal streams")
			return
		}
		if s.journalStreams.CompareAndSwap(active, active+1) {
			break
		}
	}
	defer s.journalStreams.Add(-1)

	controller := http.NewResponseController(w)
	setDeadline := func() error {
		return controller.SetWriteDeadline(time.Now().Add(journalWriteTimeout))
	}
	flush := func() error {
		if err := controller.Flush(); err != nil {
			return err
		}
		// A deadline is only needed during writes, not between events.
		return controller.SetWriteDeadline(time.Time{})
	}
	if err := setDeadline(); err != nil {
		writeError(w, http.StatusInternalServerError, "streaming not supported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, cancel := j.Subscribe()
	defer cancel()
	if _, err := io.WriteString(w, ": ok\n\n"); err != nil || flush() != nil {
		return
	}
	generation := j.Generation()
	eventPrefix := "id: " + generation + "\ndata: "
	// EventSource can retain an earlier ID across reconnects. Tag each payload too.
	writeEntry := func(entry journal.Entry) error {
		raw, _ := json.Marshal(struct {
			panelEntry
			Generation string `json:"generation"`
		}{panelEntry{entry, entry.ClientName}, generation})
		_, err := fmt.Fprintf(w, "%s%s\n\n", eventPrefix, raw)
		return err
	}
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	// A browser can keep EventSource open across logout or session expiry.
	for {
		select {
		case <-r.Context().Done():
			// net/http may write a final frame after the handler returns.
			_ = setDeadline()
			return
		case <-ping.C:
			if setDeadline() != nil || !s.panelAuthorized(r) {
				return
			}
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
		case e := <-ch:
			if setDeadline() != nil || !s.panelAuthorized(r) {
				return
			}
			if err := writeEntry(e); err != nil {
				return
			}
			// Batch writes to avoid flushing once per entry under load.
			for n := len(ch); n > 0; n-- {
				if err := writeEntry(<-ch); err != nil {
					return
				}
			}
		}
		if flush() != nil {
			return
		}
	}
}

// journalExport writes a redacted text export for since (default: 24h),
// excluding configured secrets and the panel token.
func (s *Server) journalExport(w http.ResponseWriter, r *http.Request) {
	k, j, ok := s.journalOf(w, r)
	if !ok {
		return
	}
	since := 24 * time.Hour
	if d, err := time.ParseDuration(r.URL.Query().Get("since")); err == nil && d > 0 {
		since = d
	}
	mask := s.D.Mask()
	token := s.Token
	full := func(t string) string {
		if token != "" {
			t = strings.ReplaceAll(t, token, "•••")
		}
		return mask(t)
	}
	name := fmt.Sprintf("keenproxy-%s-%s.log", k, time.Now().Format("20060102-1504"))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if err := j.Export(w, k, time.Now().Add(-since), full); err != nil {
		s.Log.Warn("journal export", "err", err)
	}
}
