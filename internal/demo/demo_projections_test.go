package demo

import (
	"net/netip"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDemoDeviceProjectionRegression(t *testing.T) {
	printer := daemon.Device{
		MAC: "a4:83:e7:10:20:30", IP: "192.168.7.21", RouterLabel: "Office printer",
		Hostname: "demo-printer", HostnameSource: "dhcp", RoutingSource: "network",
	}
	nas := daemon.Device{
		MAC: "f0:18:98:44:55:66", IP: "192.168.7.35", Hostname: "demo-nas.local",
		HostnameSource: "dns", RoutingSource: "network",
	}
	unnamed := daemon.Device{MAC: "3c:22:fb:77:88:99", IP: "192.168.7.52", RoutingSource: "network"}
	assertDevices := func(t *testing.T, got, want []daemon.Device) {
		t.Helper()
		require.Equal(t, want, got, "device snapshot")
	}

	for _, tt := range []struct {
		name        string
		cfg         model.Config
		source      string
		printerMode model.Mode
		nasMode     model.Mode
	}{
		{name: "NoProfilesOrClients", source: "network"},
		{name: "EmptyProfilesAndClients", cfg: model.Config{NDMSProfiles: []model.NDMSProfile{}, Clients: []model.Client{}}, source: "network"},
		{name: "PrinterProfileOnly", cfg: model.Config{NDMSPolicy: "ndms-policy-direct"}, source: "ndms", printerMode: model.ModeSplit, nasMode: model.ModeOff},
		{name: "NASProfileOnly", cfg: model.Config{NDMSPolicy: "ndms-policy-vpn"}, source: "ndms", printerMode: model.ModeOff, nasMode: model.ModeSplit},
		{name: "MissingProfileDiscardsOverlay", cfg: model.Config{NDMSProfiles: []model.NDMSProfile{
			{ID: "ndms-policy-direct", AllGroups: true}, {ID: "ndms-policy-vpn", AllGroups: true}, {ID: "missing-profile"},
		}}, source: "network"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wantPrinter, wantNAS := printer, nas
			wantPrinter.Mode, wantPrinter.RoutingSource = tt.printerMode, tt.source
			wantNAS.Mode, wantNAS.RoutingSource = tt.nasMode, tt.source
			d := &Demo{cfg: &tt.cfg}
			assertDevices(t, d.Devices(), []daemon.Device{wantPrinter, wantNAS, unnamed})
		})
	}

	t.Run("ClientPrecedenceAndAppendOrder", func(t *testing.T) {
		d := &Demo{cfg: &model.Config{
			NDMSPolicy: "ndms-policy-vpn",
			Clients: []model.Client{
				{MAC: "A4-83-E7-10-20-30", IP: "192.0.2.21", Name: "Printer policy", Mode: model.ModeFull},
				{MAC: "f0-18-98-44-55-66", Name: "File share"},
				{MAC: "3C-22-FB-77-88-99", Name: "Media", Target: model.TargetDirect},
				{MAC: "02-00-00-00-00-01", IP: "192.0.2.200", Name: "Pinned tunnel", Mode: model.ModeOff},
				{MAC: "synthetic-unparsed", Name: "Unparsed identity"},
				{MAC: "02:00:00:00:00:01", IP: "192.0.2.201", Name: "Renamed tunnel"},
				{MAC: "a4:83:e7:10:20:30", Name: "Renamed printer"},
				{MAC: "02:00:00:00:00:02", IP: "192.0.2.202", Name: "Pinned identity"},
				{MAC: "02:00:00:00:00:03", Name: "Late target", Target: model.TargetDirect},
				{MAC: "02:00:00:00:00:04", Name: "Wrapped fallback"},
			},
		}}
		wantPrinter, wantNAS, wantMedia := printer, nas, unnamed
		wantPrinter.Client, wantPrinter.Mode, wantPrinter.RoutingSource = "Renamed printer", model.ModeFull, "manual"
		wantNAS.Client, wantNAS.Mode, wantNAS.RoutingSource = "File share", model.ModeSplit, "ndms"
		wantMedia.Client, wantMedia.RoutingSource = "Media", "manual"
		assertDevices(t, d.Devices(), []daemon.Device{
			wantPrinter, wantNAS, wantMedia,
			{MAC: "02:00:00:00:00:01", IP: "192.0.2.200", Client: "Renamed tunnel", Mode: model.ModeOff, RoutingSource: "manual"},
			{MAC: "synthetic-unparsed", IP: "192.168.7.50", Client: "Unparsed identity", RoutingSource: "network"},
			{MAC: "02:00:00:00:00:02", IP: "192.0.2.202", Client: "Pinned identity", RoutingSource: "network"},
			{MAC: "02:00:00:00:00:03", IP: "192.168.7.90", Client: "Late target", RoutingSource: "manual"},
			{MAC: "02:00:00:00:00:04", IP: "192.168.7.10", Client: "Wrapped fallback", RoutingSource: "network"},
		})
	})

	t.Run("SnapshotsAreDetached", func(t *testing.T) {
		d := &Demo{cfg: &model.Config{Clients: []model.Client{{MAC: "02:00:00:00:00:01", Name: "Attached"}}}}
		got := d.Devices()
		want := []daemon.Device{
			printer, nas, unnamed,
			{MAC: "02:00:00:00:00:01", IP: "192.168.7.10", Client: "Attached", RoutingSource: "network"},
		}
		assertDevices(t, got, want)
		got[0].Hostname = "Edited printer"
		got[3].Client = "Edited client"
		assertDevices(t, d.Devices(), want)
	})
}

func TestDemoDeviceSnapshotsDuringConfigReplacement(t *testing.T) {
	a := &model.Config{NDMSPolicy: "ndms-policy-vpn", Clients: []model.Client{{MAC: "f0:18:98:44:55:66", Name: "Profile name"}}}
	b := &model.Config{Clients: []model.Client{{MAC: "f0:18:98:44:55:66", Name: "Manual name", Mode: model.ModeOff}}}
	d := &Demo{cfg: a}
	done := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			assert.Fail(t, "configuration writer did not finish")
		}
	})
	go func() {
		defer close(done)
		for range 32 {
			// Publish only immutable fixtures under the lock used by Apply.
			d.mu.Lock()
			d.cfg = b
			d.mu.Unlock()
			d.mu.Lock()
			d.cfg = a
			d.mu.Unlock()
		}
	}()
	profile := daemon.Device{
		MAC: "f0:18:98:44:55:66", IP: "192.168.7.35", Hostname: "demo-nas.local",
		HostnameSource: "dns", Client: "Profile name", Mode: model.ModeSplit, RoutingSource: "ndms",
	}
	manual := profile
	manual.Client, manual.Mode, manual.RoutingSource = "Manual name", model.ModeOff, "manual"
	for range 32 {
		got := d.Devices()
		require.Len(t, got, 3, "snapshot did not contain a complete NAS state: %+v", got)
		require.True(t, got[1] == profile || got[1] == manual, "snapshot did not contain a complete NAS state: %+v", got)
	}
}

func TestDemoDomainsOmitsUnappliedCachedRecords(t *testing.T) {
	d := newDemoRefreshFixture()
	// A name can retain a cached answer after its group is removed.
	demoResolve(d.domainCache, []string{"retired.test", "cdn.applied.test"})

	got := d.Domains().Records
	require.Len(t, got, 1, "visible records = %+v, want only cdn.applied.test", got)
	require.Equal(t, "cdn.applied.test", got[0].Name, "visible records")

	saved := d.domainCache.Snapshot([]string{"retired.test"})
	require.Len(t, saved, 1, "retired record was missing from the backing cache: %+v", saved)
	require.Equal(t, "retired.test", saved[0].Name, "retired record was missing from the backing cache")
}

func newDemoRefreshFixture() *Demo {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return &Demo{
		cfg: &model.Config{Groups: []model.Group{{
			Name: "Synthetic routes", Target: model.TargetDirect,
			Entries: []string{"applied.test", "failure.invalid"},
		}}},
		domainCache: domaincache.New(func() time.Time { return now }),
	}
}

func TestDemoRefreshDomainsValidatesWholeBatch(t *testing.T) {
	for _, tt := range []struct {
		name, last, wantError string
		preview               bool
	}{
		{name: "invalid name", last: " ", wantError: "invalid domain"},
		{name: "IP is not a preview domain", last: "192.0.2.7", preview: true, wantError: "invalid domain"},
		{name: "unapplied name", last: "draft.test", wantError: "domain not applied"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := newDemoRefreshFixture()
			got, err := d.RefreshDomains(t.Context(), []string{"applied.test", tt.last}, tt.preview)
			assert.EqualError(t, err, tt.wantError, "refresh status = %+v", got)
			assert.Equal(t, daemon.DomainStatus{}, got, "refresh status")
			assert.Empty(t, d.domainCache.Snapshot(nil), "invalid batch published cache records")
		})
	}
}

func TestDemoRefreshDomainsKeepsPreviewSeparate(t *testing.T) {
	d := newDemoRefreshFixture()
	got, err := d.RefreshDomains(t.Context(), []string{"failure.invalid", "CDN.Applied.Test. # fixture"}, false)
	require.NoError(t, err)
	checkDemoRefreshStatus(t, got, "demo", []string{"cdn.applied.test", "failure.invalid"})
	if len(got.Records) == 2 {
		checkDemoRefreshAddress(t, got.Records[0])
		failed := got.Records[1]
		assert.Equal(t, "Demo: DNS NXDOMAIN", failed.Error, "synthetic negative answer = %+v", failed)
		assert.Empty(t, failed.Addresses, "synthetic negative answer = %+v", failed)
	}
	assert.Equal(t, got, d.Domains(), "applied refresh did not publish the returned status")
	before := d.domainCache.Snapshot(nil)

	const wantPreviewApplication = "preview"
	preview, err := d.RefreshDomains(t.Context(), []string{"next.applied.test", "DRAFT.TEST."}, true)
	require.NoError(t, err)
	checkDemoRefreshStatus(t, preview, wantPreviewApplication, []string{"draft.test", "next.applied.test"})
	for _, record := range preview.Records {
		checkDemoRefreshAddress(t, record)
	}
	assert.Equal(t, before, d.domainCache.Snapshot(nil), "preview changed the applied cache")
}

func checkDemoRefreshStatus(t *testing.T, status daemon.DomainStatus, application string, wantNames []string) {
	t.Helper()
	assert.Equal(t, application, status.Application, "status application")
	assert.True(t, status.Demo, "status demo")
	assert.NotNil(t, status.Conflicts, "status conflicts")
	assert.Empty(t, status.Conflicts, "status conflicts")
	var names []string
	for _, r := range status.Records {
		names = append(names, r.Name)
	}
	assert.Equal(t, wantNames, names, "record names")
}

func checkDemoRefreshAddress(t *testing.T, record domaincache.Record) {
	t.Helper()
	assert.Equal(t, "demo", record.Source, "record %q", record.Name)
	assert.Empty(t, record.Error, "record %q", record.Name)
	if !assert.Len(t, record.Addresses, 1, "record %q = %+v, want one synthetic documentation IPv4 address", record.Name, record) {
		return
	}
	addr, err := netip.ParseAddr(record.Addresses[0].IP)
	if assert.NoError(t, err, "record %q address = %q, want documentation IPv4", record.Name, record.Addresses[0].IP) {
		assert.True(t, netip.MustParsePrefix("203.0.113.0/24").Contains(addr), "record %q address = %q, want documentation IPv4", record.Name, record.Addresses[0].IP)
	}
}
