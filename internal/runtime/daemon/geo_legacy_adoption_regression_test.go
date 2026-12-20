package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip/geoiptest"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestGeoLegacyAdoptionBoundaries(t *testing.T) {
	const url = "https://geo.example.invalid/database.mmdb"
	first := model.GeoIPDatabase{ID: "first", URL: url, Enabled: true}
	next := model.GeoIPDatabase{ID: "next", URL: url, Enabled: true}
	for _, tc := range []struct {
		name        string
		ineligible  bool
		referenced  bool
		occupied    bool
		readOnly    bool
		invalid     bool
		wantMove    bool
		wantLevel   string
		wantMessage string
	}{
		{
			name: "first_eligible", ineligible: true, wantMove: true,
			wantLevel: "INFO", wantMessage: "IP database migrated",
		},
		{name: "disabled_local_reference", referenced: true},
		{name: "occupied_first_destination", occupied: true},
		{
			name: "rename_failure", readOnly: true,
			wantLevel: "WARN", wantMessage: "IP database migration failed",
		},
		{name: "invalid_legacy", invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "geo")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			legacy := filepath.Join(dir, "country.mmdb")
			if tc.invalid {
				if err := os.WriteFile(legacy, []byte("not an MMDB"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := geoiptest.WriteTestDB(legacy, map[string]string{"192.0.2.0/24": "FI"}); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(legacy, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			legacyBytes, err := os.ReadFile(legacy)
			if err != nil {
				t.Fatal(err)
			}
			dbs := []model.GeoIPDatabase{first, next}
			if tc.ineligible {
				dbs = append([]model.GeoIPDatabase{
					{ID: "disabled", URL: url},
					{ID: "category", URL: url, Kind: model.GeoIPKindCategory, Enabled: true},
					{ID: "local", File: filepath.Join(dir, "other.mmdb"), Enabled: true},
				}, dbs...)
			}
			if tc.referenced {
				// The stored path is deliberately not clean, and the reference
				// appears after both candidates even though it is disabled.
				dbs = append(dbs, model.GeoIPDatabase{ID: "reference", File: dir + "/./country.mmdb"})
			}
			want := map[string][]byte{"country.mmdb": legacyBytes}
			if tc.occupied {
				existing := []byte("existing download")
				if err := os.WriteFile(filepath.Join(dir, "first.mmdb"), existing, 0o600); err != nil {
					t.Fatal(err)
				}
				want["first.mmdb"] = existing
			}
			if tc.readOnly {
				t.Cleanup(func() {
					if err := os.Chmod(dir, 0o700); err != nil {
						t.Error(err)
					}
				})
				if err := os.Chmod(dir, 0o500); err != nil {
					t.Fatal(err)
				}
				err := os.WriteFile(filepath.Join(dir, "permission-probe"), nil, 0o600)
				if err == nil {
					t.Skip("process can write to the read-only fixture directory")
				}
				if !errors.Is(err, fs.ErrPermission) {
					t.Fatalf("read-only fixture: %v", err)
				}
			}
			if tc.wantMove {
				delete(want, "country.mmdb")
				want["first.mmdb"] = legacyBytes
			}

			var logs bytes.Buffer
			d := &Daemon{geoRuntime: geoRuntime{geoStore: &geoip.Store{Dir: dir}}, log: slog.New(slog.NewJSONHandler(&logs, nil))}
			d.adoptLegacyGeo(&model.Config{GeoIP: model.GeoIP{Databases: dbs}})

			files, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(files) != len(want) {
				t.Errorf("found %d files, want %d: %v", len(files), len(want), files)
			}
			for _, file := range files {
				expected, ok := want[file.Name()]
				if !ok || !file.Type().IsRegular() {
					t.Errorf("unexpected entry %s", file.Name())
					continue
				}
				got, err := os.ReadFile(filepath.Join(dir, file.Name()))
				if err != nil || !bytes.Equal(got, expected) {
					t.Errorf("%s contents changed or unreadable: %v", file.Name(), err)
				}
			}
			if tc.wantLevel == "" {
				if logs.Len() != 0 {
					t.Errorf("unexpected migration log: %s", &logs)
				}
				return
			}
			var record struct {
				Level string
				Msg   string
				ID    string
				Err   string
			}
			if err := json.Unmarshal(logs.Bytes(), &record); err != nil {
				t.Fatalf("want one migration log, got %q: %v", &logs, err)
			}
			if record.Level != tc.wantLevel || record.Msg != tc.wantMessage || record.ID != "first" ||
				(record.Err != "") != tc.readOnly {
				t.Errorf("wrong migration log: %+v", record)
			}
		})
	}
}
