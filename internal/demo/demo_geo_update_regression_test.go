package demo

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDemoGeoUpdatePreservesAvailability(t *testing.T) {
	for _, tt := range []struct {
		name        string
		id          string
		via         string
		carrierUp   bool
		localOnly   bool
		fresh       bool
		wantErr     string
		wantPresent string
		wantLoaded  string
	}{
		{name: "implicit direct on fresh demo", fresh: true, wantPresent: "local,first,last", wantLoaded: "local,first,last"},
		{name: "explicit direct route", via: "direct", wantPresent: "local,first,existing,last", wantLoaded: "local,first,last"},
		{name: "available carrier", via: "edge", carrierUp: true, wantPresent: "local,first,existing,last", wantLoaded: "local,first,last"},
		{
			name: "unavailable carrier", via: "edge",
			wantErr:     `GeoIP download via "edge": detour carrier is unavailable`,
			wantPresent: "local,existing", wantLoaded: "local",
		},
		{
			name: "unavailable route with no enabled remotes", via: "edge",
			localOnly: true, wantPresent: "local,existing", wantLoaded: "local",
		},
		{
			name: "explicit disabled database", id: "disabled", via: "edge", carrierUp: true,
			wantPresent: "local,disabled,existing", wantLoaded: "local",
		},
		{
			name: "explicit local on unavailable route", id: "local", via: "edge",
			wantPresent: "local,existing", wantLoaded: "local",
		},
		{
			name: "unknown database on unavailable route", id: "missing", via: "edge",
			wantErr:     `unknown database "missing"`,
			wantPresent: "local,existing", wantLoaded: "local",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := &Demo{
				cfg: &model.Config{
					Connections: []model.Connection{
						{ID: "edge", Detour: "carrier", Fallback: model.TargetDirect},
						{ID: "carrier", Disabled: !tt.carrierUp},
					},
					GeoIP: model.GeoIP{DownloadVia: tt.via, Databases: []model.GeoIPDatabase{
						{ID: "local", Enabled: true, File: "synthetic.mmdb"},
						{ID: "first", Enabled: !tt.localOnly},
						{ID: "disabled"},
						{ID: "existing"},
						{ID: "last", Enabled: !tt.localOnly},
					}},
				},
			}
			if !tt.fresh {
				d.geoFetched = map[string]bool{"existing": true}
			}
			err := d.UpdateGeo(t.Context(), tt.id)
			if (err == nil && tt.wantErr != "") || (err != nil && err.Error() != tt.wantErr) {
				t.Fatalf("update %q error = %v; want %q", tt.id, err, tt.wantErr)
			}
			var present, loaded []string
			for _, db := range d.GeoDatabases() {
				if db.Present {
					present = append(present, db.ID)
				}
				if db.Loaded {
					loaded = append(loaded, db.ID)
				}
			}
			if got := strings.Join(present, ","); got != tt.wantPresent {
				t.Errorf("present databases = %q; want %q", got, tt.wantPresent)
			}
			if got := strings.Join(loaded, ","); got != tt.wantLoaded {
				t.Errorf("loaded databases = %q; want %q", got, tt.wantLoaded)
			}
		})
	}
}
