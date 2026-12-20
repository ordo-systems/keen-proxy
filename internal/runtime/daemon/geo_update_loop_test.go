package daemon

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func newGeoDatabaseSweepTestDaemon(t *testing.T) *Daemon {
	t.Helper()
	return &Daemon{
		geoRuntime: geoRuntime{
			geoStore: &geoip.Store{
				Dir: t.TempDir(),
				Now: func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
			},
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

func TestGeoUpdateLoopContract(t *testing.T) {
	t.Run("startup_wake_tick_and_retry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d, logs := geoLoopFixture(t)
			local := filepath.Join(t.TempDir(), "countries.mmdb")
			writeGeoPublicationFixture(t, local, map[string]string{"192.0.2.0/25": "FI", "192.0.2.128/25": "SE"})
			db := openGeoPublicationFixture(t, local)
			d.geo.set = geoip.NewSet(geoip.Member{ID: "local", DB: db})
			defer d.geo.set.Close()
			d.geoWake = make(chan struct{}, 1)
			d.apply.serverHosts = map[string]string{"primary": "192.0.2.1", "unknown": "203.0.113.1"}
			var calls atomic.Int32
			d.geoStore.Client.Transport = geoUpdateTransport(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				if got := r.URL.String(); got != "https://geo.example/db.mmdb" {
					t.Errorf("unexpected request URL %q", got)
				}
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
			})

			_, stop := startGeoLoopFixture(t, d, t.Context())
			defer stop()
			synctest.Wait()
			check := func(wantCalls int32, want map[string]string) {
				t.Helper()
				d.mu.Lock()
				countries := d.geo.conns
				d.mu.Unlock()
				if got := calls.Load(); got != wantCalls || !maps.Equal(countries, want) {
					t.Errorf("requests=%d countries=%v; want requests=%d countries=%v", got, countries, wantCalls, want)
				}
			}
			check(1, map[string]string{"primary": "FI"})

			d.mu.Lock()
			d.apply.serverHosts = map[string]string{"replacement": "192.0.2.200"}
			d.mu.Unlock()
			d.wakeGeo()
			synctest.Wait()
			want := map[string]string{"replacement": "SE"}
			check(1, want) // A wake refreshes flags, but does not bypass backoff.
			time.Sleep(10*time.Minute - time.Nanosecond)
			synctest.Wait()
			check(1, want)
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			check(2, want) // The periodic check retries when the state is due.
			stop()
			if !strings.Contains(logs.String(), `level=WARN msg="IP database update failed"`) ||
				!strings.Contains(logs.String(), "Fixture: IP database request: HTTP 503") {
				t.Errorf("missing loop warning with database identity and status: %s", logs)
			}
		})
	})

	for _, name := range []string{"busy", "superseded", "engine_closed", "canceled"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, logs := geoLoopFixture(t)
				// Leave wake disabled to isolate one attempt. Cadence and
				// ordinary wake behavior are exercised separately above.
				d.geo.conns = map[string]string{"obsolete": "FI"}
				if name == "busy" {
					if !d.geoStore.TryLock() {
						t.Fatal("could not reserve fixture store")
					}
					defer d.geoStore.Unlock()
				}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var calls int
				d.geoStore.Client.Transport = geoUpdateTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					switch name {
					case "busy":
						t.Error("attempt reached the transport with the store reserved")
					case "superseded":
						d.mu.Lock()
						d.cancelGeoUpdateLocked(errGeoSuperseded)
						d.mu.Unlock()
					case "engine_closed":
						// Deliver the attempt cancellation used by the engine's
						// lifetime callback, without starting an outbound.
						d.mu.Lock()
						d.geoUpdate.cancel(errGeoEngineClosed)
						d.mu.Unlock()
					case "canceled":
						cancel()
					}
					return nil, r.Context().Err()
				})

				done, stop := startGeoLoopFixture(t, d, ctx)
				defer stop()
				synctest.Wait()
				if name == "canceled" {
					select {
					case <-done:
					default:
						t.Error("loop did not exit after cancellation")
					}
				}
				stop()
				if name != "busy" && calls != 1 {
					t.Errorf("transport calls = %d, want 1", calls)
				}
				if got := d.geoStore.State("fixture"); got.Failures != 0 || !got.Checked.IsZero() {
					t.Errorf("quiet outcome wrote retry state: %+v", got)
				}
				if len(d.geo.conns) != 0 {
					t.Errorf("quiet outcome retained obsolete flags: %v", d.geo.conns)
				}
				if strings.Contains(logs.String(), "level=WARN") {
					t.Errorf("quiet outcome emitted a warning: %s", logs)
				}
			})
		})
	}
}

func geoLoopFixture(t *testing.T) (*Daemon, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	d := &Daemon{
		cfg: &model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
			{ID: "fixture", Name: "Fixture", URL: "https://geo.example/db.mmdb", Enabled: true},
		}}},
		geoRuntime: geoRuntime{geoStore: geoip.NewStore(t.TempDir())},
		log:        slog.New(slog.NewTextHandler(&logs, nil)),
		journals:   journal.NewSet(""),
	}
	return d, &logs
}

func startGeoLoopFixture(t *testing.T, d *Daemon, parent context.Context) (<-chan struct{}, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 11*time.Minute)
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.runGeoUpdates(ctx)
	}()
	return done, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("geography update loop did not stop")
		}
	}
}

func TestGeoActivationRetryRegression(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	future := now.Add(time.Minute)
	secondBackoff := now.Add(20 * time.Minute)
	for _, tt := range []struct {
		name         string
		manual       bool
		deadline     time.Time
		wantFailures int
		wantDeadline time.Time
		wantError    string
	}{
		{name: "automatic before deadline", deadline: future, wantFailures: 1, wantDeadline: future},
		{name: "automatic at deadline", deadline: now, wantFailures: 2, wantDeadline: secondBackoff},
		{
			name: "manual before deadline", manual: true, deadline: future,
			wantFailures: 2, wantDeadline: secondBackoff,
			wantError: "activate saved configuration: context canceled",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{Groups: []model.Group{{Countries: []string{"FI"}}}}
			d := &Daemon{
				cfg: cfg,
				log: slog.New(slog.DiscardHandler),
				apply: applyRuntime{
					startupBlocked:     make(chan struct{}),
					startupGeoRecovery: true,
				},
				geoRuntime: geoRuntime{
					geoStore: &geoip.Store{Now: func() time.Time { return now }},
					geo:      geoState{activationFailures: 1, activationNext: tt.deadline},
				},
			}
			// A canceled activation stops at Apply admission before any runtime operations.
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			d.mu.Lock()
			defer d.mu.Unlock()
			err := d.retryGeoActivationLocked(ctx, tt.manual)
			if tt.wantError == "" {
				if err != nil {
					t.Errorf("activation retry error = %v, want nil", err)
				}
			} else if !errors.Is(err, context.Canceled) || err.Error() != tt.wantError {
				t.Errorf("activation retry error = %v, want %q wrapping context.Canceled", err, tt.wantError)
			}
			if d.geo.activationFailures != tt.wantFailures || !d.geo.activationNext.Equal(tt.wantDeadline) {
				t.Errorf("activation retry state = (%d, %s), want (%d, %s)",
					d.geo.activationFailures, d.geo.activationNext, tt.wantFailures, tt.wantDeadline)
			}
			if d.cfg != cfg || !d.apply.startupGeoRecovery || d.apply.startupBlocked == nil {
				t.Error("failed or skipped retry must leave saved recovery pending")
			}
		})
	}
}
