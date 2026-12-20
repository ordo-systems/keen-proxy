package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
)

func TestDNSListenerConfigProjectsOrdinaryLANs(t *testing.T) {
	d := &Daemon{cfg: &model.Config{LAN: model.LAN{Interface: "br-lan"}}}

	single := d.dnsListenerConfig()
	assert.False(t, single.IPv4Only, "single LAN IPv4Only")
	assert.Empty(t, single.BindInterface, "single LAN bind interface")

	d.cfg.LAN.AdditionalInterfaces = []string{"br-guest"}
	multiple := d.dnsListenerConfig()
	assert.True(t, multiple.IPv4Only, "multiple LANs IPv4Only")
	assert.Empty(t, multiple.BindInterface, "multiple LANs bind interface")
}
