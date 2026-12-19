package configstore

import (
	"path/filepath"
	"strings"
	"testing"
)

// A link saved by an earlier release with a malformed query pair must load in
// both storage formats, and a corrected revision must replace it.
func TestSavedLinkWithMalformedQueryCanBeCorrected(t *testing.T) {
	const broken = "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&type=ws&path=/a;b"
	const fixed = "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&type=ws&path=%2Fa%3Bb"
	raw := strings.Replace(legacyFixture, "connections: []", "connections: [{id: saved, type: link, disabled: true, link: '"+broken+"'}]", 1)
	for _, managed := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		putFile(t, path, []byte(raw))
		if managed {
			if err := Migrate(path); err != nil {
				t.Fatalf("migrate: %v", err)
			}
		}
		cfg := loadCurrent(t, path)
		if got := cfg.Connections[0].Link; got != broken {
			t.Fatalf("managed=%t: loaded link %q", managed, got)
		}
		cfg.Connections[0].Link = fixed
		saveConfig(t, path, cfg)
		if got := loadCurrent(t, path).Connections[0].Link; got != fixed {
			t.Fatalf("managed=%t: corrected link was not persisted: %q", managed, got)
		}
	}
}
