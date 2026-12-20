package daemon

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
	require.NoError(t, os.Rename(replacement, local))

	addr := netip.MustParseAddr("10.2.0.1")
	check := func(want string) {
		t.Helper()
		got, err := d.LookupGeo(addr, "")
		require.NoError(t, err, "country for replacement prefix")
		require.Equal(t, want, got.Country, "country for replacement prefix")
	}
	require.NoError(t, d.updateGeo(t.Context(), "", false))
	check("")
	require.NoError(t, d.UpdateGeo(t.Context(), "off"))
	check("")
	require.EqualError(t, d.UpdateGeo(t.Context(), "absent"), `unknown database "absent"`)
	require.NoError(t, d.UpdateGeo(t.Context(), "on"))
	check("FI")
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "geoip-fi.json"))
	require.NoError(t, err, "country rule set")
	require.Contains(t, string(raw), "10.2.0.0/16", "country rule set did not replace the old prefix")
	require.NotContains(t, string(raw), "10.1.0.0/16", "country rule set did not replace the old prefix")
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
		if wantErr == "" {
			require.NoError(t, err)
		} else {
			require.EqualError(t, err, wantErr)
		}
		require.Equal(t, wantPaths, paths, "request order")
		entries := d.Journal(journal.Audit).Find(journal.Query{Text: "IP database update failed"}, nil).Entries
		require.Len(t, entries, wantAudits, "failure audit count")
		require.Equal(t, second, entries[0].Details, "failure audit order and details changed: %+v", entries[:2])
		require.Equal(t, first, entries[1].Details, "failure audit order and details changed: %+v", entries[:2])
	}
	order := []string{"/z", "/a"}
	check(false, first+"\n"+second, order, 2)
	now = now.Add(10*time.Minute - time.Second)
	check(false, "", nil, 2)
	now = now.Add(time.Second)
	check(false, first+"\n"+second, order, 2)
	check(true, first+"\n"+second, order, 4)
	for _, id := range []string{"z", "a"} {
		require.Equal(t, 3, d.geoStore.State(id).Failures, "stored failure count for %s", id)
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
		require.NoError(t, err)
		return string(b)
	}
	var priorDB string
	if afterBody {
		writeGeo(t, dbPath, map[string]string{"10.0.0.0/8": "FI"})
		priorDB = readFile(dbPath)
		require.NoError(t, os.WriteFile(statePath, []byte(priorState), 0o600))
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
	// Join before daemon and temporary directory cleanup, even after require failure.
	defer func() {
		stop()
		cancel()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			assert.Fail(t, "UpdateGeo did not finish before test cleanup")
		}
	}()
	select {
	case path := <-started:
		require.Equal(t, "/first", path, "first request")
	case <-ctx.Done():
		require.FailNow(t, "download did not start")
	}
	if afterBody {
		require.Equal(t, partial, readFile(dbPath+".tmp.download"), "raw download before cancellation")
	}
	require.ErrorIs(t, d.UpdateGeo(ctx, "later"), geoip.ErrBusy, "concurrent update")
	stop()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled, "active update")
		require.EqualError(t, err, "First: context canceled", "active update")
	case <-ctx.Done():
		require.FailNow(t, "run cancellation did not stop the download")
	}
	// A reservation leak would return busy rather than the run cancellation.
	require.Same(t, context.Canceled, d.UpdateGeo(ctx, "later"), "update after run cancellation")
	select {
	case path := <-started:
		require.FailNowf(t, "attempt continued after cancellation", "%s", path)
	default:
	}
	entries, err := os.ReadDir(d.geoStore.Dir)
	require.NoError(t, err)
	for _, entry := range entries {
		assert.True(t, afterBody && (entry.Name() == "first.mmdb" || entry.Name() == "first.json"), "canceled download left unexpected file %s", entry.Name())
	}
	if afterBody {
		assert.Equal(t, priorDB, readFile(dbPath), "canceled download replaced the prior database")
		assert.Equal(t, priorState, readFile(statePath), "canceled download changed prior state")
	}
	require.Empty(t, d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries, "cancellation produced an audit entry")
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
					assert.NoError(t, context.Cause(replacement), "stale publication canceled the replacement")
				}()
			}

			commits := 0
			err := d.geoUpdateOptions(attempt, nil).Publish(func() error {
				commits++
				return nil
			})
			if tt.want == nil {
				assert.NoError(t, err, "Publish error")
				assert.NoError(t, context.Cause(ctx), "attempt cause")
			} else {
				assert.Same(t, tt.want, err, "Publish error")
				assert.Same(t, tt.want, context.Cause(ctx), "attempt cause")
			}
			wantCommits := 0
			if tt.want == nil {
				wantCommits = 1
			}
			assert.Equal(t, wantCommits, commits, "commit calls")
		})
	}
}
