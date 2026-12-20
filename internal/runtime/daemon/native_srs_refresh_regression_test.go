package daemon

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/sagernet/sing-box/adapter"
)

func TestNativeSRSRefreshAdmissionOrder(t *testing.T) {
	d := &Daemon{
		cfg: &model.Config{NativeRuleSets: []model.NativeRuleSet{
			{ID: "upload"},
			{ID: "feed", URL: "https://127.0.0.1/feed.srs"},
		}},
		apply: applyRuntime{startupBlocked: make(chan struct{})},
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	d.nativeSRSWork.Lock()
	err := d.RefreshNativeSRS(ctx, "missing")
	d.nativeSRSWork.Unlock()
	if !errors.Is(err, ErrNativeSRSBusy) {
		t.Fatalf("busy refresh returned %v, want busy before lookup", err)
	}
	for _, id := range []string{"missing", "upload"} {
		if err := d.RefreshNativeSRS(ctx, id); !errors.Is(err, ErrNativeSRSUnknown) {
			t.Errorf("%s returned %v, want unknown before recovery or cancellation", id, err)
		}
	}
	if err := d.RefreshNativeSRS(ctx, "feed"); !errors.Is(err, ErrNativeSRSActivationBlocked) {
		t.Fatalf("blocked refresh returned %v, want recovery before cancellation", err)
	}
	if got := d.NativeSRSStatuses()[1]; got.CheckedAt != 0 || got.Error != "" {
		t.Fatalf("blocked refresh changed download status: %+v", got)
	}
}

func TestNativeSRSRefreshCanceledFeed(t *testing.T) {
	cfg := quietConfig(t)
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
	t.Cleanup(d.shutdown)
	old, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "old.example"))
	if err != nil {
		t.Fatal(err)
	}
	queued, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "queued.example"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.NativeRuleSets = []model.NativeRuleSet{
		{ID: "feed", Name: "Feed", URL: "https://127.0.0.1/feed.srs", Digest: old},
		{ID: "other", Name: "Other", URL: "https://127.0.0.1/other.srs", Digest: old},
	}
	cfg.Groups = []model.Group{{Name: "Routes", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := d.RefreshNativeSRS(ctx, "other"); !errors.Is(err, context.Canceled) {
		t.Fatalf("other source check returned %v, want cancellation", err)
	}
	other := d.NativeSRSStatuses()[1]
	if other.CheckedAt == 0 || other.Error != context.Canceled.Error() {
		t.Fatalf("other source did not report its failed check: %+v", other)
	}

	d.mu.Lock()
	state := d.nativeSRSState["feed"]
	state.PendingDigest = queued
	d.nativeSRSState["feed"] = state
	d.mu.Unlock()
	if err := d.RefreshNativeSRS(ctx, "feed"); !errors.Is(err, context.Canceled) {
		t.Fatalf("forced fetch with pending bytes returned %v, want cancellation", err)
	}
	statuses := d.NativeSRSStatuses()
	if got := statuses[1]; got.ID != "other" || got.CheckedAt != other.CheckedAt || got.Error != other.Error || got.ActiveDigest != old {
		t.Fatalf("refreshing feed changed the other source's published status: %+v, before %+v", got, other)
	}
	checked := statuses[0]
	if checked.ActiveDigest != old || checked.PendingDigest != queued || checked.Error != context.Canceled.Error() || checked.CheckedAt == 0 {
		t.Fatalf("canceled fetch changed the staged or active version: %+v", checked)
	}

	flow := holdNativeSRSRefreshTraffic(t, d)
	if err := d.refreshNativeSRS(t.Context(), "feed", false); err != nil {
		t.Fatalf("retry with active traffic returned %v", err)
	}
	if got := d.NativeSRSStatuses()[0]; got.PendingDigest != queued || got.ActiveDigest != old ||
		got.CheckedAt != checked.CheckedAt || got.Error != "" {
		t.Fatalf("traffic did not defer the staged feed without a new check: %+v", got)
	}
	if err := flow.Close(); err != nil {
		t.Fatal(err)
	}

	var diagnostic NativeSRSDiagnostic
	if err := d.refreshNativeSRS(ctx, "feed", false); !errors.As(err, &diagnostic) || errors.Is(err, context.Canceled) {
		t.Fatalf("canceled pending activation returned %v, want safe activation diagnostic", err)
	}
	got := d.NativeSRSStatuses()[0]
	if got.ActiveDigest != old || got.PendingDigest != "" || got.Error != diagnostic.Error() || got.CheckedAt != checked.CheckedAt {
		t.Fatalf("failed activation did not clear the candidate without rechecking: %+v", got)
	}
	if rev := d.Config().Revision; rev != cfg.Revision {
		t.Fatalf("canceled refresh committed a new revision: %s", rev)
	}
	// Deferring already downloaded raw bytes must not erase the earlier
	// failure. The failed activation makes this the second retry interval.
	state = nativeSRSRefreshStateForSchedule(d, "feed")
	at := time.Unix(got.CheckedAt, 0)
	if nativeSRSRefreshDue(at.Add(30*time.Second), state) || !nativeSRSRefreshDue(at.Add(time.Minute), state) {
		t.Fatal("deferral discarded the raw source's preceding failure: expected a one-minute backoff")
	}
}

func TestNativeSRSRefreshGeoSiteReturnsToDailySchedule(t *testing.T) {
	const url = "https://127.0.0.1/catalog.dat"
	for _, tc := range []struct {
		name, domain string
		deferForFlow bool
	}{
		{name: "unchanged", domain: "old.example"},
		{name: "activated", domain: "new.example"},
		{name: "deferred then activated", domain: "new.example", deferForFlow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			cfg := quietConfig(t)
			cfg.GeoSiteURL = url
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
			t.Cleanup(d.shutdown)
			t.Cleanup(d.closeGeoSite)
			if err := d.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			installNativeSRSRefreshCatalog(t, d, url, "old.example")
			old, err := d.StageGeoSite(ctx, url, []string{"github"})
			if err != nil {
				t.Fatal(err)
			}
			cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "feed", Name: "Feed", URL: url, Digest: old, GeoSiteTags: "github"}}
			cfg.Groups = []model.Group{{Name: "Routes", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
			if err := d.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			stopped, cancel := context.WithCancel(ctx)
			cancel()
			if err := d.RefreshNativeSRS(stopped, "feed"); !errors.Is(err, context.Canceled) {
				t.Fatalf("initial check returned %v, want cancellation", err)
			}

			installNativeSRSRefreshCatalog(t, d, url, tc.domain)
			want, err := d.StageGeoSite(ctx, url, []string{"github"})
			if err != nil {
				t.Fatal(err)
			}
			var flow net.Conn
			if tc.deferForFlow {
				flow = holdNativeSRSRefreshTraffic(t, d)
			}
			if err := d.refreshNativeSRS(ctx, "feed", false); err != nil {
				t.Fatal(err)
			}
			if flow != nil {
				pending := d.NativeSRSStatuses()[0]
				if pending.PendingDigest != want || pending.ActiveDigest != old || pending.CheckedAt == 0 || pending.Error != "" {
					t.Fatalf("traffic did not defer the newly verified catalog: %+v", pending)
				}
				if !nativeSRSRefreshDue(time.Unix(pending.CheckedAt, 0), nativeSRSRefreshStateForSchedule(d, "feed")) {
					t.Fatal("verified catalog remained in fetch backoff while activation was deferred")
				}
				if err := flow.Close(); err != nil {
					t.Fatal(err)
				}
				// With the DAT gone, only the previously verified SRS can be
				// activated without another download.
				d.nativeSRSWork.Lock()
				d.closeGeoSite()
				d.nativeSRSWork.Unlock()
				if err := d.refreshNativeSRS(ctx, "feed", false); err != nil {
					t.Fatalf("retry without cached DAT failed: %v", err)
				}
			}
			got := d.NativeSRSStatuses()[0]
			if got.ActiveDigest != want || got.PendingDigest != "" || got.Error != "" || got.CheckedAt == 0 {
				t.Fatalf("successful catalog check did not leave the verified digest active: %+v", got)
			}
			at := time.Unix(got.CheckedAt, 0)
			state := nativeSRSRefreshStateForSchedule(d, "feed")
			if nativeSRSRefreshDue(at.Add(time.Hour), state) || !nativeSRSRefreshDue(at.Add(24*time.Hour), state) {
				t.Fatal("successful catalog check did not resume the daily schedule")
			}
		})
	}
}

func holdNativeSRSRefreshTraffic(t *testing.T, d *Daemon) net.Conn {
	t.Helper()
	inbound, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	flow := d.stats.RoutedConnection(t.Context(), inbound, adapter.InboundContext{}, nil, tagOutbound{tag: model.TargetDirect})
	t.Cleanup(func() { _ = flow.Close() })
	return flow
}

func nativeSRSRefreshStateForSchedule(d *Daemon, id string) NativeSRSStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.nativeSRSState[id]
}

func installNativeSRSRefreshCatalog(t *testing.T, d *Daemon, url, domain string) *geoSiteTestReader {
	t.Helper()
	reader := installTestGeoSite(t, d, url, map[string]string{"github": domain})
	// A paused or slow offline test should never need to fetch this fixture.
	d.nativeSRSWork.Lock()
	d.geoSite.expires = time.Date(9999, time.December, 31, 0, 0, 0, 0, time.UTC)
	d.nativeSRSWork.Unlock()
	return reader
}

func TestNativeSRSRefreshCatalogOutcomeOrder(t *testing.T) {
	for _, tc := range []struct {
		name        string
		domain      string
		supersede   bool
		cancelRead  bool
		wantErr     error
		wantPending bool
	}{
		{name: "unchanged digest before recovery", domain: "old.example"},
		{name: "fetch failure before recovery", domain: "new.example", cancelRead: true, wantErr: context.Canceled, wantPending: true},
		{name: "revision before fetch failure and recovery", domain: "new.example", supersede: true, cancelRead: true, wantErr: ErrNativeSRSUnknown, wantPending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const url = "https://127.0.0.1/catalog.dat"
			cfg := quietConfig(t)
			cfg.GeoSiteURL = url
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
			t.Cleanup(d.shutdown)
			t.Cleanup(d.closeGeoSite)
			if err := d.Apply(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			installNativeSRSRefreshCatalog(t, d, url, "old.example")
			old, err := d.StageGeoSite(t.Context(), url, []string{"github"})
			if err != nil {
				t.Fatal(err)
			}
			queued, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "queued.example"))
			if err != nil {
				t.Fatal(err)
			}
			cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "feed", Name: "Feed", URL: url, Digest: old, GeoSiteTags: "github"}}
			cfg.Groups = []model.Group{{Name: "Original", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
			if err := d.Apply(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			d.mu.Lock()
			state := d.nativeSRSState["feed"]
			state.PendingDigest, state.pendingGeoSiteVersion = queued, d.geoSite.generation
			d.nativeSRSState["feed"] = state
			d.mu.Unlock()
			before := d.NativeSRSStatuses()[0]
			reader := installNativeSRSRefreshCatalog(t, d, url, tc.domain)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			wantRevision := cfg.Revision
			reader.onRead = func() {
				if _, err := d.PreviewGeoSite(ctx, url); !errors.Is(err, ErrNativeSRSBusy) {
					t.Errorf("catalog was not owned exclusively during refresh: %v", err)
				}
				if tc.supersede {
					next := d.Config()
					next.Groups[0].Name = "Edited"
					if err := d.Apply(t.Context(), next); err != nil {
						t.Fatal(err)
					}
					wantRevision = next.Revision
				}
				if tc.cancelRead {
					cancel()
				}
				d.mu.Lock()
				d.apply.rollbackPending = d.cfg
				d.mu.Unlock()
			}
			err = d.refreshNativeSRS(ctx, "feed", false)
			d.mu.Lock()
			recoveryStarted := d.apply.rollbackPending != nil
			d.apply.rollbackPending = nil
			d.mu.Unlock()
			if !recoveryStarted || !errors.Is(err, tc.wantErr) {
				t.Fatalf("refresh with interleaved recovery returned %v, want %v (catalog was read: %v)", err, tc.wantErr, recoveryStarted)
			}
			want := before
			got := d.NativeSRSStatuses()[0]
			if !tc.supersede {
				if got.CheckedAt == 0 {
					t.Fatal("catalog check did not publish its timestamp")
				}
				want.CheckedAt = got.CheckedAt
				if tc.cancelRead {
					want.Error = context.Canceled.Error()
				}
			}
			if !tc.wantPending {
				want.PendingDigest = ""
			}
			if got.ActiveDigest != want.ActiveDigest || got.PendingDigest != want.PendingDigest ||
				got.CheckedAt != want.CheckedAt || got.Error != want.Error {
				t.Fatalf("unexpected refresh status: %+v; want active %q, pending %q, checked %d, error %q",
					got, want.ActiveDigest, want.PendingDigest, want.CheckedAt, want.Error)
			}
			if got := d.Config(); got.Revision != wantRevision || got.NativeRuleSets[0].Digest != old {
				t.Fatalf("refresh replaced the committed configuration: %+v", got.NativeRuleSets)
			}
			if tc.wantErr == nil {
				cached := d.geoSite.file
				if cached == nil {
					t.Fatal("scheduled refresh evicted the cached catalog")
				}
				cancel() // Force cache eviction without making a network request.
				if err := d.RefreshNativeSRS(ctx, "feed"); !errors.Is(err, context.Canceled) {
					t.Fatalf("forced catalog refresh returned %v, want cancellation", err)
				}
				if d.geoSite.file != nil {
					t.Fatal("forced refresh kept the cached catalog")
				}
				if _, err := cached.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Fatalf("evicted catalog file was not closed: %v", err)
				}
			}
		})
	}
}
