package catalog

import (
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBundledDNSProfiles(t *testing.T) {
	ids := make(map[string]bool)
	for _, profile := range DNS {
		t.Run(profile.ID, func(t *testing.T) {
			require.NotEmpty(t, profile.ID, "incomplete or duplicate profile: %+v", profile)
			require.False(t, ids[profile.ID], "incomplete or duplicate profile: %+v", profile)
			require.NotEmpty(t, profile.Name, "incomplete or duplicate profile: %+v", profile)
			require.NotEmpty(t, profile.Source, "incomplete or duplicate profile: %+v", profile)
			ids[profile.ID] = true
			for endpoint, kind := range map[string]model.UpstreamKind{
				profile.DoH: model.UpstreamHTTPS, profile.DoT: model.UpstreamTLS, profile.IP: model.UpstreamUDP,
			} {
				parsed, err := model.ParseUpstream(endpoint)
				if assert.NoError(t, err, "%q: parse upstream", endpoint) {
					assert.Equal(t, kind, parsed.Kind, "%q: expected %s, got %v", endpoint, kind, parsed)
				}
			}
			if profile.BootstrapIP != "" {
				_, err := netip.ParseAddr(profile.BootstrapIP)
				assert.NoError(t, err, "invalid bootstrap address")
			}
		})
	}
	for _, id := range []string{"cloudflare", "google", "quad9", "adguard", "yandex", "yandex-safe", "yandex-family", "opendns", "cleanbrowsing", "controld"} {
		assert.True(t, ids[id], "missing resolver %q", id)
	}
}
