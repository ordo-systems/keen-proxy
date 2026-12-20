package daemon

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
				require.NotZero(t, status, "unexpected synthetic source %q", r.URL.Path)
				return &http.Response{StatusCode: status, Body: http.NoBody}, nil
			})}
			dbs := []model.GeoIPDatabase{
				{ID: "z", Name: "First", URL: "https://geo.example/z", Enabled: true},
				{ID: "off", Name: "Standby", URL: "https://geo.example/off"},
				{ID: "a", Name: "Last", URL: "https://geo.example/a", Enabled: true},
			}
			err := d.checkGeoDatabases(ctx, dbs, tc.id, true, nil, geoip.UpdateOptions{})
			require.EqualError(t, err, tc.wantError, "database sweep")
			if tc.cancel {
				require.ErrorIs(t, err, superseded)
			}
			require.Equal(t, tc.wantPaths, paths, "source order")
			var details []string
			for _, e := range d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries {
				require.Equal(t, "system", e.Actor, "unexpected audit event: %+v", e)
				require.Equal(t, "IP database update failed", e.Action, "unexpected audit event: %+v", e)
				require.Equal(t, "geoip", e.Target, "unexpected audit event: %+v", e)
				require.Equal(t, "warn", e.Result, "unexpected audit event: %+v", e)
				details = append(details, e.Details)
			}
			require.Equal(t, tc.wantDetails, details, "failure audit details (newest first)")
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
			assert.Fail(t, "database sweep did not finish before fixture cleanup")
		}
	}()
	select {
	case path := <-started:
		require.Equal(t, "/first", path, "first request")
	case <-parent.Done():
		require.FailNow(t, "synthetic transport did not start")
	}
	require.True(t, d.mu.TryLock(), "database sweep held the daemon lock across the transport")
	d.mu.Unlock()
	cancel()
	select {
	case <-done:
	case <-parent.Done():
		require.FailNow(t, "database sweep did not stop after cancellation")
	}
	require.ErrorIs(t, err, context.Canceled, "canceled database sweep")
	require.EqualError(t, err, "First: context canceled", "canceled database sweep")
	select {
	case path := <-started:
		assert.Failf(t, "canceled database sweep continued", "%q", path)
	default:
	}
	assert.Empty(t, d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries, "canceled database sweep emitted audit events")
	files, readErr := os.ReadDir(d.geoStore.Dir)
	assert.NoError(t, readErr, "canceled database sweep store dir")
	assert.Empty(t, files, "canceled database sweep left store files")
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
				assert.Equal(t, "https://geo.example/db.mmdb", r.URL.String(), "unexpected request URL")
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
				assert.Equal(t, wantCalls, calls.Load(), "requests")
				assert.Equal(t, want, countries, "countries")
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
			assert.Contains(t, logs.String(), `level=WARN msg="IP database update failed"`)
			assert.Contains(t, logs.String(), "Fixture: IP database request: HTTP 503")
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
					require.True(t, d.geoStore.TryLock(), "could not reserve fixture store")
					defer d.geoStore.Unlock()
				}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var calls int
				d.geoStore.Client.Transport = geoUpdateTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					switch name {
					case "busy":
						assert.Fail(t, "attempt reached the transport with the store reserved")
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
						assert.Fail(t, "loop did not exit after cancellation")
					}
				}
				stop()
				if name != "busy" {
					assert.Equal(t, 1, calls, "transport calls")
				}
				got := d.geoStore.State("fixture")
				assert.Zero(t, got.Failures, "quiet outcome wrote retry state: %+v", got)
				assert.True(t, got.Checked.IsZero(), "quiet outcome wrote retry state: %+v", got)
				assert.Empty(t, d.geo.conns, "quiet outcome retained obsolete flags")
				assert.NotContains(t, logs.String(), "level=WARN", "quiet outcome emitted a warning")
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
			require.FailNow(t, "geography update loop did not stop")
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
				assert.NoError(t, err, "activation retry error")
			} else {
				assert.ErrorIs(t, err, context.Canceled, "activation retry error")
				assert.EqualError(t, err, tt.wantError, "activation retry error")
			}
			assert.Equal(t, tt.wantFailures, d.geo.activationFailures, "activation retry failures")
			assert.True(t, d.geo.activationNext.Equal(tt.wantDeadline), "activation retry deadline = %s, want %s", d.geo.activationNext, tt.wantDeadline)
			assert.Same(t, cfg, d.cfg, "failed or skipped retry must leave saved recovery pending")
			assert.True(t, d.apply.startupGeoRecovery, "failed or skipped retry must leave saved recovery pending")
			assert.NotNil(t, d.apply.startupBlocked, "failed or skipped retry must leave saved recovery pending")
		})
	}
}
