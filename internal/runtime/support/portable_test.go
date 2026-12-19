package support

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestParseYAMLBackupVersionsAndNormalization(t *testing.T) {
	t.Run("legacy omitted version", func(t *testing.T) {
		raw := []byte("lan:\n  interface: br0\ngroups: []\n")
		cfg, err := ParseYAMLBackup(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.LAN.Interface != "br0" {
			t.Fatalf("interface = %q, want br0", cfg.LAN.Interface)
		}
	})

	t.Run("v2 normalized to v1 with version last", func(t *testing.T) {
		raw := []byte("groups:\n  - name: Work\n    target: direct\n    entries:\n      - example.org\nschema_version: 2\n")
		cfg, err := ParseYAMLBackup(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.SchemaVersion != 1 {
			t.Fatalf("SchemaVersion = %d, want 1", cfg.SchemaVersion)
		}
		if len(cfg.Groups) != 1 || cfg.Groups[0].Name != "Work" || cfg.Groups[0].Target != model.TargetDirect {
			t.Fatalf("unexpected groups: %+v", cfg.Groups)
		}
	})

	t.Run("v2 empty groups sequence", func(t *testing.T) {
		raw := []byte("schema_version: 2\ngroups: []\n")
		cfg, err := ParseYAMLBackup(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.SchemaVersion != 1 || len(cfg.Groups) != 0 {
			t.Fatalf("unexpected config: version=%d groups=%+v", cfg.SchemaVersion, cfg.Groups)
		}
	})
}

func TestParseYAMLBackupRejectsInvalidDocuments(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "unknown field",
			yaml:    "schema_version: 1\nunknown_key: true\n",
			wantErr: "parse configuration",
		},
		{
			name:    "multi document",
			yaml:    "schema_version: 1\n---\nschema_version: 1\n",
			wantErr: "exactly one YAML document",
		},
		{
			name:    "unsupported schema version",
			yaml:    "schema_version: 3\ngroups: []\n",
			wantErr: "versions 1 and 2 are supported",
		},
		{
			name:    "v2 fractional version",
			yaml:    "schema_version: 2.5\ngroups: []\n",
			wantErr: "explicit integer",
		},
		{
			name:    "v2 merged headers",
			yaml:    "<<: {schema_version: 2, groups: []}\n",
			wantErr: "explicit integer",
		},
		{
			name:    "v2 missing inline groups",
			yaml:    "schema_version: 2\n",
			wantErr: "inline sequence of groups",
		},
		{
			name:    "v2 null groups",
			yaml:    "schema_version: 2\ngroups: null\n",
			wantErr: "inline sequence of groups",
		},
		{
			name:    "v2 null group member",
			yaml:    "schema_version: 2\ngroups: [null]\n",
			wantErr: "inline sequence of groups",
		},
		{
			name:    "confirmed_lans rejected by ValidateImport",
			yaml:    "schema_version: 2\ngroups: []\nlan:\n  confirmed_lans:\n    br1: " + strings.Repeat("ab", 32) + "\n",
			wantErr: "confirmed_lans",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseYAMLBackup([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ParseYAMLBackup() err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}
