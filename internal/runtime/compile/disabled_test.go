package compile

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDisabledPresetHasNoDNSOrRouting(t *testing.T) {
	c := &model.Config{Groups: []model.Group{{Name: "installed but off", Target: "direct", Disabled: true, Entries: []string{"example.com"}}}}
	c.Defaults()
	assert.Empty(t, DomainNames(c), "disabled preset participates in DNS")
	assert.False(t, MatchesDomain(c, "example.com"), "disabled preset participates in DNS")
	assert.Empty(t, DNSRuleSets(c, nil), "disabled preset participates in DNS")
	dir := t.TempDir()
	sets, block, routed, _ := groupRuleSets(c, dir, dir, "")
	assert.Empty(t, sets, "disabled preset compiled")
	assert.Empty(t, block, "disabled preset compiled")
	assert.Empty(t, routed, "disabled preset compiled")
	c.Groups[0].Disabled = false
	assert.Len(t, DomainNames(c), 1, "enabled preset missing")
}
