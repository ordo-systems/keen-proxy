package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"maps"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/geoip"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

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
			d.serverHosts = map[string]string{"primary": "192.0.2.1", "unknown": "203.0.113.1"}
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
			d.serverHosts = map[string]string{"replacement": "192.0.2.200"}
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
		geoStore: geoip.NewStore(t.TempDir()),
		log:      slog.New(slog.NewTextHandler(&logs, nil)),
		journals: journal.NewSet(""),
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
