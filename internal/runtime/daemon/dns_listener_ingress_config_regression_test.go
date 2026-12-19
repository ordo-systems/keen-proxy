package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDNSListenerConfigProjectsOrdinaryLANs(t *testing.T) {
	d := &Daemon{cfg: &model.Config{LAN: model.LAN{Interface: "br-lan"}}}

	single := d.dnsListenerConfig()
	if single.IPv4Only || single.BindInterface != "" {
		t.Errorf("single LAN: IPv4Only = %t, bind interface = %q; want false and no interface binding",
			single.IPv4Only, single.BindInterface)
	}

	d.cfg.LAN.AdditionalInterfaces = []string{"br-guest"}
	multiple := d.dnsListenerConfig()
	if !multiple.IPv4Only || multiple.BindInterface != "" {
		t.Errorf("multiple LANs: IPv4Only = %t, bind interface = %q; want true and no interface binding",
			multiple.IPv4Only, multiple.BindInterface)
	}
}
