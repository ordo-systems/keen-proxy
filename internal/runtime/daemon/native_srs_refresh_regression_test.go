package daemon

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/sagernet/sing-box/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	require.ErrorIs(t, err, ErrNativeSRSBusy, "busy refresh should fail before lookup")
	for _, id := range []string{"missing", "upload"} {
		assert.ErrorIs(t, d.RefreshNativeSRS(ctx, id), ErrNativeSRSUnknown, "%s should fail unknown before recovery or cancellation", id)
	}
	require.ErrorIs(t, d.RefreshNativeSRS(ctx, "feed"), ErrNativeSRSActivationBlocked, "blocked refresh should fail recovery before cancellation")
	got := d.NativeSRSStatuses()[1]
	require.Zero(t, got.CheckedAt, "blocked refresh changed download status: %+v", got)
	require.Empty(t, got.Error, "blocked refresh changed download status: %+v", got)
}

func TestNativeSRSRefreshCanceledFeed(t *testing.T) {
	cfg := quietConfig(t)
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
	t.Cleanup(d.shutdown)
	old, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "old.example"))
	require.NoError(t, err)
	queued, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "queued.example"))
	require.NoError(t, err)
	cfg.NativeRuleSets = []model.NativeRuleSet{
		{ID: "feed", Name: "Feed", URL: "https://127.0.0.1/feed.srs", Digest: old},
		{ID: "other", Name: "Other", URL: "https://127.0.0.1/other.srs", Digest: old},
	}
	cfg.Groups = []model.Group{{Name: "Routes", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
	require.NoError(t, d.Apply(t.Context(), cfg))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, d.RefreshNativeSRS(ctx, "other"), context.Canceled, "other source check")
	other := d.NativeSRSStatuses()[1]
	require.NotZero(t, other.CheckedAt, "other source did not report its failed check: %+v", other)
	require.Equal(t, context.Canceled.Error(), other.Error, "other source did not report its failed check: %+v", other)

	d.mu.Lock()
	state := d.nativeSRSState["feed"]
	state.PendingDigest = queued
	d.nativeSRSState["feed"] = state
	d.mu.Unlock()
	require.ErrorIs(t, d.RefreshNativeSRS(ctx, "feed"), context.Canceled, "forced fetch with pending bytes")
	statuses := d.NativeSRSStatuses()
	gotOther := statuses[1]
	require.Equal(t, "other", gotOther.ID, "refreshing feed changed the other source's published status: %+v, before %+v", gotOther, other)
	require.Equal(t, other.CheckedAt, gotOther.CheckedAt, "refreshing feed changed the other source's published status: %+v, before %+v", gotOther, other)
	require.Equal(t, other.Error, gotOther.Error, "refreshing feed changed the other source's published status: %+v, before %+v", gotOther, other)
	require.Equal(t, old, gotOther.ActiveDigest, "refreshing feed changed the other source's published status: %+v, before %+v", gotOther, other)
	checked := statuses[0]
	require.Equal(t, old, checked.ActiveDigest, "canceled fetch changed the active version: %+v", checked)
	require.Equal(t, queued, checked.PendingDigest, "canceled fetch changed the staged version: %+v", checked)
	require.Equal(t, context.Canceled.Error(), checked.Error, "canceled fetch error: %+v", checked)
	require.NotZero(t, checked.CheckedAt, "canceled fetch timestamp: %+v", checked)

	flow := holdNativeSRSRefreshTraffic(t, d)
	require.NoError(t, d.refreshNativeSRS(t.Context(), "feed", false), "retry with active traffic")
	got := d.NativeSRSStatuses()[0]
	require.Equal(t, queued, got.PendingDigest, "traffic did not defer the staged feed: %+v", got)
	require.Equal(t, old, got.ActiveDigest, "traffic did not defer the staged feed: %+v", got)
	require.Equal(t, checked.CheckedAt, got.CheckedAt, "traffic rechecked the staged feed: %+v", got)
	require.Empty(t, got.Error, "traffic left stale error on deferred feed: %+v", got)
	require.NoError(t, flow.Close())

	var diagnostic NativeSRSDiagnostic
	err = d.refreshNativeSRS(ctx, "feed", false)
	require.ErrorAs(t, err, &diagnostic, "canceled pending activation want safe activation diagnostic")
	require.NotErrorIs(t, err, context.Canceled, "canceled pending activation want safe activation diagnostic")
	got = d.NativeSRSStatuses()[0]
	require.Equal(t, old, got.ActiveDigest, "failed activation changed active digest: %+v", got)
	require.Empty(t, got.PendingDigest, "failed activation did not clear the candidate: %+v", got)
	require.Equal(t, diagnostic.Error(), got.Error, "failed activation error: %+v", got)
	require.Equal(t, checked.CheckedAt, got.CheckedAt, "failed activation rechecked: %+v", got)
	require.Equal(t, cfg.Revision, d.Config().Revision, "canceled refresh committed a new revision")
	// Deferring already downloaded raw bytes must not erase the earlier
	// failure. The failed activation makes this the second retry interval.
	state = nativeSRSRefreshStateForSchedule(d, "feed")
	at := time.Unix(got.CheckedAt, 0)
	require.False(t, nativeSRSRefreshDue(at.Add(30*time.Second), state), "deferral discarded the raw source's preceding failure: expected a one-minute backoff")
	require.True(t, nativeSRSRefreshDue(at.Add(time.Minute), state), "deferral discarded the raw source's preceding failure: expected a one-minute backoff")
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
			require.NoError(t, d.Apply(ctx, cfg))
			installNativeSRSRefreshCatalog(t, d, url, "old.example")
			old, err := d.StageGeoSite(ctx, url, []string{"github"})
			require.NoError(t, err)
			cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "feed", Name: "Feed", URL: url, Digest: old, GeoSiteTags: "github"}}
			cfg.Groups = []model.Group{{Name: "Routes", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
			require.NoError(t, d.Apply(ctx, cfg))
			stopped, cancel := context.WithCancel(ctx)
			cancel()
			require.ErrorIs(t, d.RefreshNativeSRS(stopped, "feed"), context.Canceled, "initial check")

			installNativeSRSRefreshCatalog(t, d, url, tc.domain)
			want, err := d.StageGeoSite(ctx, url, []string{"github"})
			require.NoError(t, err)
			var flow net.Conn
			if tc.deferForFlow {
				flow = holdNativeSRSRefreshTraffic(t, d)
			}
			require.NoError(t, d.refreshNativeSRS(ctx, "feed", false))
			if flow != nil {
				pending := d.NativeSRSStatuses()[0]
				require.Equal(t, want, pending.PendingDigest, "traffic did not defer the newly verified catalog: %+v", pending)
				require.Equal(t, old, pending.ActiveDigest, "traffic did not defer the newly verified catalog: %+v", pending)
				require.NotZero(t, pending.CheckedAt, "traffic did not defer the newly verified catalog: %+v", pending)
				require.Empty(t, pending.Error, "traffic did not defer the newly verified catalog: %+v", pending)
				require.True(t, nativeSRSRefreshDue(time.Unix(pending.CheckedAt, 0), nativeSRSRefreshStateForSchedule(d, "feed")),
					"verified catalog remained in fetch backoff while activation was deferred")
				require.NoError(t, flow.Close())
				// With the DAT gone, only the previously verified SRS can be
				// activated without another download.
				d.nativeSRSWork.Lock()
				d.closeGeoSite()
				d.nativeSRSWork.Unlock()
				require.NoError(t, d.refreshNativeSRS(ctx, "feed", false), "retry without cached DAT failed")
			}
			got := d.NativeSRSStatuses()[0]
			require.Equal(t, want, got.ActiveDigest, "successful catalog check did not leave the verified digest active: %+v", got)
			require.Empty(t, got.PendingDigest, "successful catalog check left pending digest: %+v", got)
			require.Empty(t, got.Error, "successful catalog check left error: %+v", got)
			require.NotZero(t, got.CheckedAt, "successful catalog check missing timestamp: %+v", got)
			at := time.Unix(got.CheckedAt, 0)
			state := nativeSRSRefreshStateForSchedule(d, "feed")
			require.False(t, nativeSRSRefreshDue(at.Add(time.Hour), state), "successful catalog check did not resume the daily schedule")
			require.True(t, nativeSRSRefreshDue(at.Add(24*time.Hour), state), "successful catalog check did not resume the daily schedule")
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
			require.NoError(t, d.Apply(t.Context(), cfg))
			installNativeSRSRefreshCatalog(t, d, url, "old.example")
			old, err := d.StageGeoSite(t.Context(), url, []string{"github"})
			require.NoError(t, err)
			queued, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "queued.example"))
			require.NoError(t, err)
			cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "feed", Name: "Feed", URL: url, Digest: old, GeoSiteTags: "github"}}
			cfg.Groups = []model.Group{{Name: "Original", Target: model.TargetDirect, NativeRuleSets: []string{"feed"}}}
			require.NoError(t, d.Apply(t.Context(), cfg))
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
				_, err := d.PreviewGeoSite(ctx, url)
				assert.ErrorIs(t, err, ErrNativeSRSBusy, "catalog was not owned exclusively during refresh")
				if tc.supersede {
					next := d.Config()
					next.Groups[0].Name = "Edited"
					require.NoError(t, d.Apply(t.Context(), next))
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
			require.True(t, recoveryStarted, "catalog was not read")
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr, "refresh with interleaved recovery")
			} else {
				require.NoError(t, err, "refresh with interleaved recovery")
			}
			want := before
			got := d.NativeSRSStatuses()[0]
			if !tc.supersede {
				require.NotZero(t, got.CheckedAt, "catalog check did not publish its timestamp")
				want.CheckedAt = got.CheckedAt
				if tc.cancelRead {
					want.Error = context.Canceled.Error()
				}
			}
			if !tc.wantPending {
				want.PendingDigest = ""
			}
			require.Equal(t, want.ActiveDigest, got.ActiveDigest, "unexpected refresh status: %+v", got)
			require.Equal(t, want.PendingDigest, got.PendingDigest, "unexpected refresh status: %+v", got)
			require.Equal(t, want.CheckedAt, got.CheckedAt, "unexpected refresh status: %+v", got)
			require.Equal(t, want.Error, got.Error, "unexpected refresh status: %+v", got)
			committed := d.Config()
			require.Equal(t, wantRevision, committed.Revision, "refresh replaced the committed configuration: %+v", committed.NativeRuleSets)
			require.Equal(t, old, committed.NativeRuleSets[0].Digest, "refresh replaced the committed configuration: %+v", committed.NativeRuleSets)
			if tc.wantErr == nil {
				cached := d.geoSite.file
				require.NotNil(t, cached, "scheduled refresh evicted the cached catalog")
				cancel() // Force cache eviction without making a network request.
				require.ErrorIs(t, d.RefreshNativeSRS(ctx, "feed"), context.Canceled, "forced catalog refresh")
				require.Nil(t, d.geoSite.file, "forced refresh kept the cached catalog")
				_, err := cached.Stat()
				require.ErrorIs(t, err, os.ErrClosed, "evicted catalog file was not closed")
			}
		})
	}
}
