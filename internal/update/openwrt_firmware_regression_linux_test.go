package update

import (
	"path/filepath"
	"testing"
)

func TestOpenWrtFirmwareOrdinaryQuotedVersions(t *testing.T) {
	for _, tc := range []struct {
		name, release, series string
	}{
		{"exact_series", "DISTRIB_RELEASE='24.10'\n", "24.10"},
		{"double_quoted_patch", "DISTRIB_RELEASE=\"25.12.3\"\n", "25.12"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture-release")
			writeTreeFile(t, path, tc.release, 0600)
			if !openWrtFirmware(path, tc.series) {
				t.Fatalf("release %q did not match series %q", tc.release, tc.series)
			}
		})
	}
}
