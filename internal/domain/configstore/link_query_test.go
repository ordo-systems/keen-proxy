package configstore

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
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
			require.NoError(t, Migrate(path), "migrate")
		}
		cfg := loadCurrent(t, path)
		require.Equal(t, broken, cfg.Connections[0].Link, "managed=%t: loaded link", managed)
		cfg.Connections[0].Link = fixed
		saveConfig(t, path, cfg)
		require.Equal(t, fixed, loadCurrent(t, path).Connections[0].Link, "managed=%t: corrected link was not persisted", managed)
	}
}
