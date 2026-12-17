package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/geoip"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func newGeoDatabaseSweepTestDaemon(t *testing.T) *Daemon {
	t.Helper()
	return &Daemon{
		geoStore: &geoip.Store{
			Dir: t.TempDir(),
			Now: func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
		},
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		journals: journal.Set{journal.Audit: journal.New(journal.Options{})},
	}
}

func TestGeoDatabaseSweepOfflineSelectionRegression(t *testing.T) {
	for _, tc := range []struct {
		name        string
		id          string
		cancel      bool
		wantPaths   []string
		wantError   string
		wantDetails []string
	}{
		{
			name: "ordered_failures_skip_disabled", wantPaths: []string{"/z", "/a"},
			wantError: "First: IP database request: HTTP 502\nLast: IP database request: HTTP 503",
			wantDetails: []string{
				"Last: IP database request: HTTP 503", "First: IP database request: HTTP 502",
			},
		},
		{
			name: "specific_disabled", id: "off", wantPaths: []string{"/off"},
			wantError:   "Standby: IP database request: HTTP 504",
			wantDetails: []string{"Standby: IP database request: HTTP 504"},
		},
		{name: "unknown", id: "missing", wantError: `unknown database "missing"`},
		{name: "canceled_before_lookup", id: "missing", cancel: true, wantError: "sweep superseded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newGeoDatabaseSweepTestDaemon(t)
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			superseded := errors.New("sweep superseded")
			if tc.cancel {
				cancel(superseded)
			}
			var paths []string
			d.geoStore.Client = &http.Client{Transport: geoUpdateTransport(func(r *http.Request) (*http.Response, error) {
				paths = append(paths, r.URL.Path)
				status := map[string]int{"/z": 502, "/off": 504, "/a": 503}[r.URL.Path]
				if status == 0 {
					t.Fatalf("unexpected synthetic source %q", r.URL.Path)
				}
				return &http.Response{StatusCode: status, Body: http.NoBody}, nil
			})}
			dbs := []model.GeoIPDatabase{
				{ID: "z", Name: "First", URL: "https://geo.example/z", Enabled: true},
				{ID: "off", Name: "Standby", URL: "https://geo.example/off"},
				{ID: "a", Name: "Last", URL: "https://geo.example/a", Enabled: true},
			}
			err := d.checkGeoDatabases(ctx, dbs, tc.id, true, nil, geoip.UpdateOptions{})
			if err == nil || err.Error() != tc.wantError || tc.cancel && !errors.Is(err, superseded) {
				t.Fatalf("database sweep returned %v, want %q", err, tc.wantError)
			}
			if !slices.Equal(paths, tc.wantPaths) {
				t.Fatalf("source order = %q, want %q", paths, tc.wantPaths)
			}
			var details []string
			for _, e := range d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries {
				if e.Actor != "system" || e.Action != "IP database update failed" || e.Target != "geoip" || e.Result != "warn" {
					t.Fatalf("unexpected audit event: %+v", e)
				}
				details = append(details, e.Details)
			}
			if !slices.Equal(details, tc.wantDetails) {
				t.Fatalf("failure audit details (newest first) = %q, want %q", details, tc.wantDetails)
			}
		})
	}
}

func TestGeoDatabaseSweepCancellationRegression(t *testing.T) {
	d := newGeoDatabaseSweepTestDaemon(t)
	parent, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	ctx, cancel := context.WithCancel(parent)
	started := make(chan string, 2)
	d.geoStore.Client = &http.Client{Transport: geoUpdateTransport(func(r *http.Request) (*http.Response, error) {
		started <- r.URL.Path
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	dbs := []model.GeoIPDatabase{
		{ID: "first", Name: "First", URL: "https://geo.example/first", Enabled: true},
		{ID: "later", URL: "https://geo.example/later", Enabled: true},
	}
	done := make(chan struct{})
	var err error
	go func() {
		defer close(done)
		err = d.checkGeoDatabases(ctx, dbs, "", true, nil, geoip.UpdateOptions{})
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("database sweep did not finish before fixture cleanup")
		}
	}()
	select {
	case path := <-started:
		if path != "/first" {
			t.Fatalf("first request = %q, want /first", path)
		}
	case <-parent.Done():
		t.Fatal("synthetic transport did not start")
	}
	if !d.mu.TryLock() {
		t.Fatal("database sweep held the daemon lock across the transport")
	}
	d.mu.Unlock()
	cancel()
	select {
	case <-done:
	case <-parent.Done():
		t.Fatal("database sweep did not stop after cancellation")
	}
	if !errors.Is(err, context.Canceled) || err.Error() != "First: context canceled" {
		t.Fatalf("canceled database sweep returned %v, want first-source cancellation", err)
	}
	select {
	case path := <-started:
		t.Errorf("canceled database sweep continued to %q", path)
	default:
	}
	if entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries; len(entries) != 0 {
		t.Errorf("canceled database sweep emitted audit events: %+v", entries)
	}
	if files, err := os.ReadDir(d.geoStore.Dir); err != nil || len(files) != 0 {
		t.Errorf("canceled database sweep left store files: %v (%v)", files, err)
	}
}
