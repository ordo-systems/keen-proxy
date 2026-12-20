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
