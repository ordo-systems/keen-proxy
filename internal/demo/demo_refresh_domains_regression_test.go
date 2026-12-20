package demo

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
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
			if err == nil || err.Error() != tt.wantError || !reflect.DeepEqual(got, daemon.DomainStatus{}) {
				t.Errorf("refresh = (%+v, %v), want empty status and %q", got, err, tt.wantError)
			}
			if saved := d.domainCache.Snapshot(nil); len(saved) != 0 {
				t.Errorf("invalid batch published %d cache records", len(saved))
			}
		})
	}
}

func TestDemoRefreshDomainsKeepsPreviewSeparate(t *testing.T) {
	d := newDemoRefreshFixture()
	got, err := d.RefreshDomains(t.Context(), []string{"failure.invalid", "CDN.Applied.Test. # fixture"}, false)
	if err != nil {
		t.Fatal(err)
	}
	checkDemoRefreshStatus(t, got, "demo", []string{"cdn.applied.test", "failure.invalid"})
	if len(got.Records) == 2 {
		checkDemoRefreshAddress(t, got.Records[0])
		failed := got.Records[1]
		if failed.Error != "Demo: DNS NXDOMAIN" || len(failed.Addresses) != 0 {
			t.Errorf("synthetic negative answer = %+v, want NXDOMAIN without addresses", failed)
		}
	}
	if cached := d.Domains(); !reflect.DeepEqual(cached, got) {
		t.Errorf("applied refresh did not publish the returned status: %+v", cached)
	}
	before := d.domainCache.Snapshot(nil)

	const wantPreviewApplication = "preview"
	preview, err := d.RefreshDomains(t.Context(), []string{"next.applied.test", "DRAFT.TEST."}, true)
	if err != nil {
		t.Fatal(err)
	}
	checkDemoRefreshStatus(t, preview, wantPreviewApplication, []string{"draft.test", "next.applied.test"})
	for _, record := range preview.Records {
		checkDemoRefreshAddress(t, record)
	}
	if after := d.domainCache.Snapshot(nil); !reflect.DeepEqual(after, before) {
		t.Errorf("preview changed the applied cache: before %+v, after %+v", before, after)
	}
}

func checkDemoRefreshStatus(t *testing.T, status daemon.DomainStatus, application string, wantNames []string) {
	t.Helper()
	if status.Application != application || !status.Demo || status.Conflicts == nil || len(status.Conflicts) != 0 {
		t.Errorf("status application = %q, demo = %t, conflicts = %v; want %q, true, empty map",
			status.Application, status.Demo, status.Conflicts, application)
	}
	var names []string
	for _, r := range status.Records {
		names = append(names, r.Name)
	}
	if !slices.Equal(names, wantNames) {
		t.Errorf("record names = %q, want %q", names, wantNames)
	}
}

func checkDemoRefreshAddress(t *testing.T, record domaincache.Record) {
	t.Helper()
	if record.Source != "demo" || record.Error != "" || len(record.Addresses) != 1 {
		t.Errorf("record %q = %+v, want one synthetic documentation IPv4 address", record.Name, record)
		return
	}
	addr, err := netip.ParseAddr(record.Addresses[0].IP)
	if err != nil || !netip.MustParsePrefix("203.0.113.0/24").Contains(addr) {
		t.Errorf("record %q address = %q, want documentation IPv4", record.Name, record.Addresses[0].IP)
	}
}
