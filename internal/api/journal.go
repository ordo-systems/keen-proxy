package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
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

func withPanelActor(ctx context.Context, r *http.Request) context.Context {
	return daemon.WithActor(ctx, daemon.Actor{Who: "user", From: clientIP(r)})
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
		Entries     []panelEntry        `json:"entries"`
		ClientNames map[string][]string `json:"client_names"`
	}{page, entries, page.ClientNames})
}

// journalStream delivers new journal entries as server-sent events.
func (s *Server) journalStream(w http.ResponseWriter, r *http.Request) {
	_, j, ok := s.journalOf(w, r)
	if !ok {
		return
	}
	if !s.reserveJournalStream() {
		writeError(w, http.StatusServiceUnavailable, "too many journal streams")
		return
	}
	defer s.journalStreams.Add(-1)

	controller := http.NewResponseController(w)
	if err := setJournalWriteDeadline(controller); err != nil {
		writeError(w, http.StatusInternalServerError, "streaming not supported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, cancel := j.Subscribe()
	defer cancel()
	if _, err := io.WriteString(w, ": ok\n\n"); finishJournalWrite(controller, err) != nil {
		return
	}
	s.sendJournalEvents(w, r, controller, ch, j.Generation())
}

// reserveJournalStream claims one slot without exceeding the shared cap.
func (s *Server) reserveJournalStream() bool {
	for {
		active := s.journalStreams.Load()
		if active >= maxJournalStreams {
			return false
		}
		if s.journalStreams.CompareAndSwap(active, active+1) {
			return true
		}
	}
}

func setJournalWriteDeadline(controller *http.ResponseController) error {
	return controller.SetWriteDeadline(time.Now().Add(journalWriteTimeout))
}

// finishJournalWrite flushes successful writes and clears the deadline only after a successful flush.
func finishJournalWrite(controller *http.ResponseController, err error) error {
	if err != nil {
		return err
	}
	if err := controller.Flush(); err != nil {
		return err
	}
	return controller.SetWriteDeadline(time.Time{})
}

// sendJournalEvents rechecks access at each heartbeat or entry batch.
func (s *Server) sendJournalEvents(w http.ResponseWriter, r *http.Request, controller *http.ResponseController, ch <-chan journal.Entry, generation string) {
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
	for {
		var first journal.Entry
		hasEntry := false
		select {
		case <-r.Context().Done():
			// net/http may write a final frame after the handler returns.
			_ = setJournalWriteDeadline(controller)
			return
		case <-ping.C:
		case first = <-ch:
			hasEntry = true
		}
		// A browser can keep EventSource open across logout or session expiry.
		if setJournalWriteDeadline(controller) != nil || !s.panelAuthorized(r) {
			return
		}
		var err error
		if hasEntry {
			err = writeJournalBatch(ch, first, writeEntry)
		} else {
			_, err = io.WriteString(w, ": ping\n\n")
		}
		if finishJournalWrite(controller, err) != nil {
			return
		}
	}
}

// writeJournalBatch includes only the entries buffered after the first write.
func writeJournalBatch(ch <-chan journal.Entry, first journal.Entry, writeEntry func(journal.Entry) error) error {
	if err := writeEntry(first); err != nil {
		return err
	}
	for n := len(ch); n > 0; n-- {
		if err := writeEntry(<-ch); err != nil {
			return err
		}
	}
	return nil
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
