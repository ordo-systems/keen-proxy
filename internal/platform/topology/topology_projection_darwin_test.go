package topology

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestReadConfigTopologyProjectsConfiguredIngressDarwin(t *testing.T) {
	cfg := &model.Config{LAN: model.LAN{
		Interface:            "br-uplink",
		AdditionalInterfaces: []string{"br-office", "br-home", "br-reserve"},
		WAN:                  "br-uplink",
		AdditionalWANs:       []string{"br-reserve", "wan-extra"},
	}}
	got, err := ReadConfigTopology(cfg)
	require.NoError(t, err)
	assert.Equal(t, []string{"br-office", "br-home"}, got.Ingress.Interfaces, "eligible ingress")
	const excluded = "configured WAN interface"
	wantProtected := map[string]string{"br-uplink": excluded, "br-reserve": excluded, "wan-extra": excluded}
	assert.Equal(t, wantProtected, got.ProtectedInterfaces, "protected interfaces")
	assert.Len(t, got.Ingress.Skipped, 2, "unexpected skipped ingress: %v", got.Ingress.Skipped)
	assert.Equal(t, excluded, got.Ingress.Reason("br-uplink"))
	assert.Equal(t, excluded, got.Ingress.Reason("br-reserve"))
	assert.Empty(t, got.Ingress.Reason("br-home"))
}
