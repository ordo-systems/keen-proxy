package netfilter

import (
	"maps"
	"slices"
	"testing"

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
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"br-office", "br-home"}; !slices.Equal(got.Ingress.Interfaces, want) {
		t.Errorf("eligible ingress = %v, want %v", got.Ingress.Interfaces, want)
	}
	const excluded = "configured WAN interface"
	wantProtected := map[string]string{"br-uplink": excluded, "br-reserve": excluded, "wan-extra": excluded}
	if !maps.Equal(got.ProtectedInterfaces, wantProtected) {
		t.Errorf("protected interfaces = %v, want %v", got.ProtectedInterfaces, wantProtected)
	}
	if len(got.Ingress.Skipped) != 2 || got.Ingress.Reason("br-uplink") != excluded ||
		got.Ingress.Reason("br-reserve") != excluded || got.Ingress.Reason("br-home") != "" {
		t.Errorf("unexpected skipped ingress: %v", got.Ingress.Skipped)
	}
}
