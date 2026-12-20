package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// This identifier hits the local snapshot; an unexpected fetch fails URL
// validation before DNS or a socket even without the mutation sandbox.
const nativeSRSUpdatesCatalog = "fixture://catalog.invalid/geosite.dat"

func TestNativeSRSUpdatesSchedulesSources(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, warnings, _ := nativeSRSUpdatesFixture(t,
			"old", "missing", "replaced", "raw-pending", "young", "already-checked", "upload", "catalog-pending", "catalog-backoff")
		start := time.Now()
		sources := d.cfg.NativeRuleSets
		sources[3].GeoSiteTags = "" // Already downloaded raw SRS, with no change in digest.
		sources[6].URL, sources[6].GeoSiteTags = "", ""
		for i, age := range map[int]time.Duration{0: 24 * time.Hour, 2: 25 * time.Hour, 4: 24*time.Hour - time.Minute, 5: 25 * time.Hour} {
			path := model.NativeRuleSetPath(d.nativeSRSDir, sources[i].Digest)
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			mtime := start.Add(-age)
			if err := os.Chtimes(path, mtime, mtime); err != nil {
				t.Fatal(err)
			}
		}
		replaced := sources[2]
		replaced.Name = "Previous generation"
		d.nativeSRSState["replaced"] = NativeSRSStatus{source: replaced, CheckedAt: start.Unix()}
		// A failed raw source can retry its unchanged pending blob immediately.
		// A cached GeoSite candidate is also immediate unless the check failed.
		for i, failures := range map[int]int{3: 1, 7: 0, 8: 1} {
			source := sources[i]
			d.nativeSRSState[source.ID] = NativeSRSStatus{
				source: source, ID: source.ID, PendingDigest: source.Digest, CheckedAt: start.Unix(),
				failures: failures, pendingGeoSiteVersion: d.geoSite.generation,
			}
		}
		d.nativeSRSState["already-checked"] = NativeSRSStatus{source: sources[5], ID: "already-checked", CheckedAt: start.Unix()}

		cancel, stopped := startNativeSRSUpdatesTest(t, d)
		defer func() { cancel(); <-stopped }()
		synctest.Wait()
		wantNativeSRSUpdateWarnings(t, warnings, "old", "missing", "replaced")
		wantNativeSRSUpdateCheck(t, d, "old", start.Unix())
		for _, id := range []string{"raw-pending", "catalog-pending"} {
			pending := wantNativeSRSUpdateCheck(t, d, id, start.Unix())
			if pending.PendingDigest != "" || pending.Error != "" {
				t.Fatalf("cached unchanged SRS was not accepted immediately: %+v", pending)
			}
		}
		if got := wantNativeSRSUpdateCheck(t, d, "catalog-backoff", start.Unix()); got.PendingDigest == "" || got.Error != "" {
			t.Fatalf("failed GeoSite check did not keep its pending digest until the next eligible tick: %+v", got)
		}
		wantNativeSRSUpdateCheck(t, d, "young", 0)
		wantNativeSRSUpdateCheck(t, d, "upload", 0)

		time.Sleep(time.Minute - time.Nanosecond)
		synctest.Wait()
		wantNativeSRSUpdateWarnings(t, warnings)
		wantNativeSRSUpdateCheck(t, d, "young", 0)

		time.Sleep(time.Nanosecond)
		synctest.Wait()
		wantNativeSRSUpdateWarnings(t, warnings, "young", "catalog-backoff")
		wantNativeSRSUpdateCheck(t, d, "young", start.Add(time.Minute).Unix())
		if got := wantNativeSRSUpdateCheck(t, d, "catalog-backoff", start.Add(time.Minute).Unix()); got.PendingDigest != "" || got.Error == "" {
			t.Fatalf("eligible GeoSite retry did not replace pending evidence with its current diagnostic: %+v", got)
		}
		wantNativeSRSUpdateCheck(t, d, "already-checked", start.Unix())
		wantNativeSRSUpdateCheck(t, d, "upload", 0)
	})
}

func TestNativeSRSUpdatesRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, warnings, reader := nativeSRSUpdatesFixture(t, "feed")
		source := &d.cfg.NativeRuleSets[0]
		source.GeoSiteTags = "present"
		digest, err := d.StageGeoSite(t.Context(), source.URL, []string{"present"})
		if err != nil {
			t.Fatal(err)
		}
		source.Digest = digest
		// The catalog is indexed and the active blob exists, but compiling
		// the catalog's records now returns a transient read error.
		at := time.Now()
		mtime := at.Add(-24 * time.Hour)
		if err := os.Chtimes(model.NativeRuleSetPath(d.nativeSRSDir, digest), mtime, mtime); err != nil {
			t.Fatal(err)
		}
		backing := reader.ReaderAt
		reader.ReaderAt = brokenNativeSRSUpdatesReadAt{}
		cancel, stopped := startNativeSRSUpdatesTest(t, d)
		defer func() { cancel(); <-stopped }()
		for range 3 {
			synctest.Wait()
			got := wantNativeSRSUpdateCheck(t, d, "feed", time.Now().Unix())
			if got.Error == "" {
				t.Fatalf("failed refresh did not publish its diagnostic: %+v", got)
			}
			wantNativeSRSUpdateWarnings(t, warnings, "feed")
			time.Sleep(time.Minute)
		}
		// The first two retries fit the next tick; a third failure delays
		// the next attempt to two minutes without consuming a retry in between.
		synctest.Wait()
		wantNativeSRSUpdateWarnings(t, warnings)
		wantNativeSRSUpdateCheck(t, d, "feed", at.Add(2*time.Minute).Unix())
		d.nativeSRSWork.Lock()
		reader.ReaderAt = backing
		d.nativeSRSWork.Unlock()
		time.Sleep(time.Minute)
		synctest.Wait()
		got := wantNativeSRSUpdateCheck(t, d, "feed", at.Add(4*time.Minute).Unix())
		if got.Error != "" || got.ActiveDigest != digest || got.PendingDigest != "" {
			t.Fatalf("successful retry did not retain the active SRS and clear the failure: %+v", got)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		wantNativeSRSUpdateWarnings(t, warnings)
		wantNativeSRSUpdateCheck(t, d, "feed", at.Add(4*time.Minute).Unix())
	})
}

func TestNativeSRSUpdatesRefreshInterleavings(t *testing.T) {
	for _, outcome := range []string{"cancel", "replaced", "rollback"} {
		t.Run(outcome, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, warnings, reader := nativeSRSUpdatesFixture(t, "first", "next")
				d.cfg.NativeRuleSets[0].GeoSiteTags = "present"
				if outcome == "cancel" {
					reader.ReaderAt = brokenNativeSRSUpdatesReadAt{}
				}
				started, proceed := make(chan struct{}), make(chan struct{})
				reader.onRead = func() {
					close(started)
					<-proceed
				}
				cancel, stopped := startNativeSRSUpdatesTest(t, d)
				defer func() { cancel(); <-stopped }()
				tick := time.After(time.Second)
				select {
				case <-started:
				case <-tick:
					close(proceed)
					t.Fatal("the first source did not begin its refresh before waiting for a tick")
				}
				func() {
					defer close(proceed)
					if !d.mu.TryLock() {
						t.Fatal("the scheduled catalog read blocked configuration access")
					}
					switch outcome {
					case "cancel":
						cancel()
					case "replaced":
						d.cfg.Revision = "replacement"
					case "rollback":
						d.apply.rollbackPending = d.cfg
					}
					d.mu.Unlock()
					if err := d.RefreshNativeSRS(t.Context(), "next"); !errors.Is(err, ErrNativeSRSBusy) {
						t.Fatalf("concurrent refresh during a catalog read returned %v, want busy", err)
					}
				}()
				synctest.Wait()
				if outcome == "replaced" {
					wantNativeSRSUpdateWarnings(t, warnings, "next")
					wantNativeSRSUpdateCheck(t, d, "first", 0)
					wantNativeSRSUpdateCheck(t, d, "next", time.Now().Unix())
					return
				}
				wantNativeSRSUpdateWarnings(t, warnings)
				wantNativeSRSUpdateCheck(t, d, "next", 0)
				first := wantNativeSRSUpdateCheck(t, d, "first", time.Now().Unix())
				if outcome == "cancel" {
					select {
					case <-stopped:
					default:
						t.Fatal("canceling the first refresh did not stop the updater")
					}
					if first.Error == "" {
						t.Fatal("the in-progress failure was not retained on cancellation")
					}
				} else if first.PendingDigest == "" || first.PendingDigest == first.ActiveDigest || first.Error != "" {
					t.Fatalf("late rollback did not retain the verified pending candidate: %+v", first)
				}
			})
		})
	}
}

func TestNativeSRSUpdatesCacheLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, warnings, _ := nativeSRSUpdatesFixture(t, "queued")
		source := &d.cfg.NativeRuleSets[0]
		source.GeoSiteTags = ""
		file := d.geoSite.file
		d.geoSite.expires = time.Now().Add(time.Minute)
		d.nativeSRSState[source.ID] = NativeSRSStatus{ID: source.ID, source: *source, CheckedAt: time.Now().Unix()}
		cancel, stopped := startNativeSRSUpdatesTest(t, d)
		defer func() { cancel(); <-stopped }()

		// Start with an unexpired catalog. Queue a staged, unchanged SRS
		// while work is busy at the tick where the catalog becomes stale.
		synctest.Wait()
		if _, err := file.Stat(); err != nil {
			t.Fatalf("unexpired catalog did not survive the first pass: %v", err)
		}
		func() {
			d.nativeSRSWork.Lock()
			defer d.nativeSRSWork.Unlock()
			d.mu.Lock()
			state := d.nativeSRSState[source.ID]
			state.PendingDigest = source.Digest
			d.nativeSRSState[source.ID] = state
			d.mu.Unlock()
			time.Sleep(time.Minute)
			synctest.Wait()
			if _, err := file.Stat(); err != nil {
				t.Fatalf("busy tick closed a borrowed catalog: %v", err)
			}
			if got := d.NativeSRSStatuses()[0]; got.PendingDigest == "" {
				t.Fatalf("busy tick consumed staged SRS: %+v", got)
			}
			wantNativeSRSUpdateWarnings(t, warnings)
		}()
		time.Sleep(time.Minute)
		synctest.Wait()
		if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("idle tick did not close the expired catalog: %v", err)
		}
		if got := d.NativeSRSStatuses()[0]; got.PendingDigest != "" || got.Error != "" {
			t.Fatalf("first idle tick did not accept the queued SRS: %+v", got)
		}
	})
}

func TestNativeSRSUpdatesShutdownWaitsForWork(t *testing.T) {
	d, _, _ := nativeSRSUpdatesFixture(t)
	file := d.geoSite.file
	stop, stopped := startNativeSRSUpdatesTest(t, d)
	func() {
		d.nativeSRSWork.Lock()
		defer d.nativeSRSWork.Unlock()
		stop()
		select {
		case <-stopped:
			t.Error("updater stopped while another operation owned the catalog")
		case <-time.After(25 * time.Millisecond):
		}
		if _, err := file.Stat(); err != nil {
			t.Errorf("shutdown closed the catalog before work released it: %v", err)
		}
	}()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("updater did not stop once catalog work released it")
	}
	if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("shutdown did not close the still-fresh catalog: %v", err)
	}
	if !d.nativeSRSWork.TryLock() {
		t.Fatal("shutdown left catalog work locked")
	}
	d.nativeSRSWork.Unlock()
}

func TestNativeSRSUpdatesRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, warnings, _ := nativeSRSUpdatesFixture(t, "feed")
		cfg := d.cfg
		d.cfg = nil
		cancel, stopped := startNativeSRSUpdatesTest(t, d)
		defer func() { cancel(); <-stopped }()
		synctest.Wait()
		d.mu.Lock()
		d.cfg = cfg
		d.apply.startupBlocked = make(chan struct{})
		d.apply.rollbackPending = cfg
		d.mu.Unlock()
		time.Sleep(time.Minute)
		synctest.Wait()
		wantNativeSRSUpdateCheck(t, d, "feed", 0)
		d.mu.Lock()
		d.apply.startupBlocked = nil
		d.mu.Unlock()
		time.Sleep(time.Minute)
		synctest.Wait()
		wantNativeSRSUpdateCheck(t, d, "feed", 0)
		wantNativeSRSUpdateWarnings(t, warnings)
		d.mu.Lock()
		d.apply.rollbackPending = nil
		d.mu.Unlock()
		time.Sleep(time.Minute)
		synctest.Wait()
		wantNativeSRSUpdateWarnings(t, warnings, "feed")
		wantNativeSRSUpdateCheck(t, d, "feed", time.Now().Unix())
	})
}

func nativeSRSUpdatesFixture(t *testing.T, ids ...string) (*Daemon, *nativeSRSUpdatesWarnings, *geoSiteTestReader) {
	t.Helper()
	warnings := new(nativeSRSUpdatesWarnings)
	d := &Daemon{
		cfg:                 &model.Config{GeoSiteURL: nativeSRSUpdatesCatalog},
		interceptionRuntime: interceptionRuntime{planOn: true},
		geoRuntime: geoRuntime{
			nativeSRSDir:   t.TempDir(),
			nativeSRSState: make(map[string]NativeSRSStatus),
		},
		log: slog.New(slog.NewTextHandler(warnings, nil)),
	}
	for i, id := range ids {
		d.cfg.NativeRuleSets = append(d.cfg.NativeRuleSets, model.NativeRuleSet{
			ID: id, Name: id, Digest: fmt.Sprintf("%064x", i+1), URL: nativeSRSUpdatesCatalog, GeoSiteTags: "not-in-catalog",
		})
	}
	reader := installTestGeoSite(t, d, nativeSRSUpdatesCatalog, map[string]string{"present": "present.example"})
	d.geoSite.expires = time.Now().Add(10 * time.Minute)
	return d, warnings, reader
}

type brokenNativeSRSUpdatesReadAt struct{}

func (brokenNativeSRSUpdatesReadAt) ReadAt([]byte, int64) (int, error) {
	return 0, errors.New("synthetic catalog read failure")
}

func startNativeSRSUpdatesTest(t *testing.T, d *Daemon) (context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		d.runNativeSRSUpdates(ctx)
	}()
	return cancel, stopped
}

type nativeSRSUpdatesWarnings struct {
	mu  sync.Mutex
	log bytes.Buffer
}

func (w *nativeSRSUpdatesWarnings) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.log.Write(p)
}

func wantNativeSRSUpdateWarnings(t *testing.T, warnings *nativeSRSUpdatesWarnings, ids ...string) {
	t.Helper()
	warnings.mu.Lock()
	defer warnings.mu.Unlock()
	raw := warnings.log.String()
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if _, tail, ok := strings.Cut(line, " id="); ok {
			id, _, _ := strings.Cut(tail, " ")
			got = append(got, id)
		} else if line != "" {
			t.Fatalf("unexpected updater warning: %s", line)
		}
	}
	if !slices.Equal(got, ids) {
		t.Fatalf("updater warnings for %v, want %v:\n%s", got, ids, raw)
	}
	warnings.log.Reset()
}

func wantNativeSRSUpdateCheck(t *testing.T, d *Daemon, id string, checkedAt int64) NativeSRSStatus {
	t.Helper()
	for _, got := range d.NativeSRSStatuses() {
		if got.ID == id {
			if got.CheckedAt != checkedAt {
				t.Fatalf("%s checked at %d, want %d: %+v", id, got.CheckedAt, checkedAt, got)
			}
			return got
		}
	}
	t.Fatalf("missing status for %s", id)
	return NativeSRSStatus{}
}
