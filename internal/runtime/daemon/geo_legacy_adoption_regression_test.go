package daemon

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
			require.NoError(t, os.Mkdir(dir, 0o700))
			legacy := filepath.Join(dir, "country.mmdb")
			if tc.invalid {
				require.NoError(t, os.WriteFile(legacy, []byte("not an MMDB"), 0o600))
			} else {
				require.NoError(t, geoiptest.WriteTestDB(legacy, map[string]string{"192.0.2.0/24": "FI"}))
				require.NoError(t, os.Chmod(legacy, 0o600))
			}
			legacyBytes, err := os.ReadFile(legacy)
			require.NoError(t, err)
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
				require.NoError(t, os.WriteFile(filepath.Join(dir, "first.mmdb"), existing, 0o600))
				want["first.mmdb"] = existing
			}
			if tc.readOnly {
				t.Cleanup(func() {
					assert.NoError(t, os.Chmod(dir, 0o700))
				})
				require.NoError(t, os.Chmod(dir, 0o500))
				err := os.WriteFile(filepath.Join(dir, "permission-probe"), nil, 0o600)
				if err == nil {
					t.Skip("process can write to the read-only fixture directory")
				}
				require.ErrorIs(t, err, fs.ErrPermission, "read-only fixture")
			}
			if tc.wantMove {
				delete(want, "country.mmdb")
				want["first.mmdb"] = legacyBytes
			}

			var logs bytes.Buffer
			d := &Daemon{geoRuntime: geoRuntime{geoStore: &geoip.Store{Dir: dir}}, log: slog.New(slog.NewJSONHandler(&logs, nil))}
			d.adoptLegacyGeo(&model.Config{GeoIP: model.GeoIP{Databases: dbs}})

			files, err := os.ReadDir(dir)
			require.NoError(t, err)
			assert.Len(t, files, len(want), "files: %v", files)
			for _, file := range files {
				expected, ok := want[file.Name()]
				if !assert.True(t, ok && file.Type().IsRegular(), "unexpected entry %s", file.Name()) {
					continue
				}
				got, err := os.ReadFile(filepath.Join(dir, file.Name()))
				assert.NoError(t, err, "%s unreadable", file.Name())
				assert.Equal(t, expected, got, "%s contents changed", file.Name())
			}
			if tc.wantLevel == "" {
				assert.Zero(t, logs.Len(), "unexpected migration log: %s", &logs)
				return
			}
			var record struct {
				Level string
				Msg   string
				ID    string
				Err   string
			}
			require.NoError(t, json.Unmarshal(logs.Bytes(), &record), "want one migration log, got %q", &logs)
			assert.Equal(t, tc.wantLevel, record.Level, "wrong migration log: %+v", record)
			assert.Equal(t, tc.wantMessage, record.Msg, "wrong migration log: %+v", record)
			assert.Equal(t, "first", record.ID, "wrong migration log: %+v", record)
			assert.Equal(t, tc.readOnly, record.Err != "", "wrong migration log: %+v", record)
		})
	}
}
