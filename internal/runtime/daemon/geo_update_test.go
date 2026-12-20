package daemon

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

type geoUpdateTransport func(*http.Request) (*http.Response, error)

func (f geoUpdateTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type geoUpdateBody func([]byte) (int, error)

func (f geoUpdateBody) Read(p []byte) (int, error) { return f(p) }

func newManualGeoUpdateTestDaemon(t *testing.T) (*Daemon, *model.Config) {
	t.Helper()
	d := New(Options{RuleSetDir: filepath.Join(t.TempDir(), "rule-sets")})
	t.Cleanup(d.shutdown)
	return d, quietConfig(t)
}

func TestGeoUpdateManualRereadsOnlyEnabledLocal(t *testing.T) {
	d, cfg := newManualGeoUpdateTestDaemon(t)
	local := filepath.Join(t.TempDir(), "local.mmdb")
	writeGeo(t, local, map[string]string{"10.1.0.0/16": "FI"})
	cfg.GeoIP.Databases = []model.GeoIPDatabase{
		{ID: "on", Enabled: true, File: local},
		{ID: "off", File: local},
	}
	cfg.Groups = []model.Group{{Name: "finland", Target: model.TargetDirect, Countries: []string{"FI"}}}
	d.cfg = cfg
	d.reloadGeoLocked(cfg)
	replacement := filepath.Join(t.TempDir(), "replacement.mmdb")
	writeGeo(t, replacement, map[string]string{"10.2.0.0/16": "FI"})
	if err := os.Rename(replacement, local); err != nil {
		t.Fatal(err)
	}

	addr := netip.MustParseAddr("10.2.0.1")
	check := func(want string) {
		t.Helper()
		if got, err := d.LookupGeo(addr, ""); err != nil || got.Country != want {
			t.Fatalf("country for replacement prefix = %q, want %q (err %v)", got.Country, want, err)
		}
	}
	if err := d.updateGeo(t.Context(), "", false); err != nil {
		t.Fatal(err)
	}
	check("")
	if err := d.UpdateGeo(t.Context(), "off"); err != nil {
		t.Fatal(err)
	}
	check("")
	if err := d.UpdateGeo(t.Context(), "absent"); err == nil || err.Error() != `unknown database "absent"` {
		t.Fatalf("unknown ID returned %v", err)
	}
	if err := d.UpdateGeo(t.Context(), "on"); err != nil {
		t.Fatal(err)
	}
	check("FI")
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geoip-fi.json"))
	if err != nil || !strings.Contains(string(raw), "10.2.0.0/16") || strings.Contains(string(raw), "10.1.0.0/16") {
		t.Fatalf("country rule set did not replace the old prefix: %s (%v)", raw, err)
	}
}

func TestGeoUpdateFailureOrderAndAuditBackoff(t *testing.T) {
	d, cfg := newManualGeoUpdateTestDaemon(t)
	cfg.GeoIP.Databases = []model.GeoIPDatabase{
		{ID: "z", Name: "Z first", URL: "https://geo.test/z", Enabled: true},
		{ID: "a", Name: "A second", URL: "https://geo.test/a", Enabled: true},
	}
	d.cfg = cfg
	// A corrupt enabled database must honor failure backoff even though it
	// bypasses normal freshness checks. The other DB exercises normal Due.
	writeSharedTreeMMDB(t, d.geoStore.Path("z"))
	d.reloadGeoLocked(cfg)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	d.geoStore.Now = func() time.Time { return now }
	var paths []string
	d.geoStore.Client = &http.Client{Transport: geoUpdateTransport(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.URL.Path)
		return &http.Response{StatusCode: map[string]int{"/z": 502, "/a": 503}[r.URL.Path], Body: http.NoBody}, nil
	})}
	const first = "Z first: IP database request: HTTP 502"
	const second = "A second: IP database request: HTTP 503"
	check := func(manual bool, wantErr string, wantPaths []string, wantAudits int) {
		t.Helper()
		paths = nil
		err := d.updateGeo(t.Context(), "", manual)
		if wantErr == "" && err != nil || wantErr != "" && (err == nil || err.Error() != wantErr) {
			t.Fatalf("update returned %v, want %q", err, wantErr)
		}
		if !slices.Equal(paths, wantPaths) {
			t.Fatalf("request order = %q, want %q", paths, wantPaths)
		}
		entries := d.Journal(journal.Audit).Find(journal.Query{Text: "IP database update failed"}, nil).Entries
		if len(entries) != wantAudits {
			t.Fatalf("failure audit count = %d, want %d", len(entries), wantAudits)
		}
		if entries[0].Details != second || entries[1].Details != first {
			t.Fatalf("failure audit order and details changed: %+v", entries[:2])
		}
	}
	order := []string{"/z", "/a"}
	check(false, first+"\n"+second, order, 2)
	now = now.Add(10*time.Minute - time.Second)
	check(false, "", nil, 2)
	now = now.Add(time.Second)
	check(false, first+"\n"+second, order, 2)
	check(true, first+"\n"+second, order, 4)
	for _, id := range []string{"z", "a"} {
		if got := d.geoStore.State(id).Failures; got != 3 {
			t.Fatalf("stored failure count for %s = %d, want 3", id, got)
		}
	}
}

func TestGeoUpdateRunCancellationReleasesReservation(t *testing.T) {
	testGeoUpdateRunCancellation(t, false)
}

func TestGeoUpdateRunCancellationAfterBodyStarts(t *testing.T) {
	testGeoUpdateRunCancellation(t, true)
}

func testGeoUpdateRunCancellation(t *testing.T, afterBody bool) {
	t.Helper()
	d, cfg := newManualGeoUpdateTestDaemon(t)
	cfg.GeoIP.Databases = []model.GeoIPDatabase{
		{ID: "first", Name: "First", URL: "https://geo.test/first", Enabled: true},
		{ID: "later", URL: "https://geo.test/later", Enabled: true},
	}
	d.cfg = cfg
	dbPath := d.geoStore.Path("first")
	statePath := filepath.Join(d.geoStore.Dir, "first.json")
	const priorState = `{"source":"url:https://geo.test/first","url":"https://geo.test/first","checked":"2026-01-02T03:04:05Z"}`
	const partial = "partial replacement MMDB"
	readFile := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	var priorDB string
	if afterBody {
		writeGeo(t, dbPath, map[string]string{"10.0.0.0/8": "FI"})
		priorDB = readFile(dbPath)
		if err := os.WriteFile(statePath, []byte(priorState), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	run, stop := context.WithCancel(ctx)
	d.runCtx = run
	started := make(chan string, 2)
	d.geoStore.Client = &http.Client{Transport: geoUpdateTransport(func(r *http.Request) (*http.Response, error) {
		waitForCancel := func() error {
			started <- r.URL.Path
			select {
			case <-r.Context().Done():
				return r.Context().Err()
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if !afterBody || r.URL.Path != "/first" {
			return nil, waitForCancel()
		}
		chunk := strings.NewReader(partial)
		body := geoUpdateBody(func(p []byte) (int, error) {
			if chunk.Len() != 0 {
				return chunk.Read(p)
			}
			// io.Copy asks for another read only after writing the first chunk.
			return 0, waitForCancel()
		})
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
	})}
	done := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		done <- d.UpdateGeo(ctx, "")
	}()
	// Join before daemon and temporary directory cleanup, even after t.Fatal.
	defer func() {
		stop()
		cancel()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("UpdateGeo did not finish before test cleanup")
		}
	}()
	select {
	case path := <-started:
		if path != "/first" {
			t.Fatalf("first request = %s", path)
		}
	case <-ctx.Done():
		t.Fatal("download did not start")
	}
	if afterBody {
		if got := readFile(dbPath + ".tmp.download"); got != partial {
			t.Fatalf("raw download before cancellation = %q, want %q", got, partial)
		}
	}
	if err := d.UpdateGeo(ctx, "later"); !errors.Is(err, geoip.ErrBusy) {
		t.Fatalf("concurrent update returned %v, want busy", err)
	}
	stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || err.Error() != "First: context canceled" {
			t.Fatalf("active update returned %v, want the canceled-first diagnostic", err)
		}
	case <-ctx.Done():
		t.Fatal("run cancellation did not stop the download")
	}
	// A reservation leak would return busy rather than the run cancellation.
	if err := d.UpdateGeo(ctx, "later"); err != context.Canceled {
		t.Fatalf("update after run cancellation returned %v", err)
	}
	select {
	case path := <-started:
		t.Fatalf("attempt continued to %s after cancellation", path)
	default:
	}
	entries, err := os.ReadDir(d.geoStore.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !afterBody || entry.Name() != "first.mmdb" && entry.Name() != "first.json" {
			t.Errorf("canceled download left unexpected file %s", entry.Name())
		}
	}
	if afterBody {
		if got := readFile(dbPath); got != priorDB {
			t.Error("canceled download replaced the prior database")
		}
		if got := readFile(statePath); got != priorState {
			t.Errorf("canceled download changed prior state to %q", got)
		}
	}
	if got := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries; len(got) != 0 {
		t.Fatalf("cancellation produced an audit entry: %+v", got)
	}
}

func TestGeoUpdatePublishGuard(t *testing.T) {
	requestCause := errors.New("request stopped")
	stoppedRun, stopRun := context.WithCancelCause(t.Context())
	stopRun(errors.New("run stopped"))
	stoppedEngine, stopEngine := context.WithCancelCause(t.Context())
	stopEngine(errors.New("engine stopped"))

	for _, tt := range []struct {
		name                               string
		attemptCause                       error
		closed, runStopped, stale, stopped bool
		want                               error
	}{
		{name: "attempt cause wins", attemptCause: requestCause, closed: true, runStopped: true, stale: true, stopped: true, want: requestCause},
		{name: "shutdown beats stale attempt", closed: true, stale: true, stopped: true, want: context.Canceled},
		{name: "stopped run beats stale attempt", runStopped: true, stale: true, stopped: true, want: context.Canceled},
		{name: "replacement beats engine closure", stale: true, stopped: true, want: errGeoSuperseded},
		{name: "engine closure rejects owner", stopped: true, want: errGeoEngineClosed},
		{name: "live owner can publish"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			attempt := &geoUpdate{ctx: ctx, cancel: cancel, engineCtx: t.Context()}
			d := &Daemon{
				closed:     tt.closed,
				runCtx:     t.Context(),
				geoRuntime: geoRuntime{geoUpdate: attempt},
			}
			if tt.attemptCause != nil {
				cancel(tt.attemptCause)
			}
			if tt.runStopped {
				d.runCtx = stoppedRun
			}
			if tt.stopped {
				attempt.engineCtx = stoppedEngine
			}
			if tt.stale {
				replacement, stopReplacement := context.WithCancelCause(t.Context())
				defer stopReplacement(nil)
				d.geoUpdate = &geoUpdate{ctx: replacement, cancel: stopReplacement}
				defer func() {
					if cause := context.Cause(replacement); cause != nil {
						t.Errorf("stale publication canceled the replacement: %v", cause)
					}
				}()
			}

			commits := 0
			err := d.geoUpdateOptions(attempt, nil).Publish(func() error {
				commits++
				return nil
			})
			if err != tt.want || context.Cause(ctx) != tt.want {
				t.Errorf("Publish error = %v, attempt cause = %v; want both identical to %v", err, context.Cause(ctx), tt.want)
			}
			wantCommits := 0
			if tt.want == nil {
				wantCommits = 1
			}
			if commits != wantCommits {
				t.Errorf("commit calls = %d, want %d", commits, wantCommits)
			}
		})
	}
}
