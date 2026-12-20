package demo

import (
	"context"
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

// A category-only group still yields a describable rule-set union.
func TestDemoRuleTagsIncludeCategories(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	g := model.Group{Name: "Blocked", Categories: []string{"RU-BLOCKED"}, Except: true}
	require.Equal(t, "geocat-ru-blocked", tagsOf(g), "tags")
	g.Countries = []string{"RU"}
	require.Equal(t, "[geoip-ru geocat-ru-blocked]", tagsOf(g), "tags")
	journal.DescribeRule(cfg, "source_ip_cidr=192.168.7.0/24 && !(rule_set="+tagsOf(g)+")")
}

// Without country databases the demo reports nothing loaded, and labels
// shared by category databases appear once.
func TestDemoGeoCategoriesOnly(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	for i, db := range cfg.GeoIP.Databases {
		cfg.GeoIP.Databases[i].Enabled = db.IsCategory()
	}
	d := New(cfg)
	st := d.Status(context.Background()).GeoIP
	require.False(t, st.Loaded, "status: %+v", st)
	require.Equal(t, 0, st.Active, "status: %+v", st)
	require.Equal(t, 2, st.Categories, "status: %+v", st)
	require.NotEmpty(t, st.Error, "status: %+v", st)
	res, err := d.LookupGeo(netip.MustParseAddr("185.199.108.1"), "")
	require.NoError(t, err, "lookup")
	require.Len(t, res.Results, 2, "lookup: %+v", res)
	require.Equal(t, []string{"RU-BLOCKED"}, res.Categories, "lookup: %+v", res)
	require.Empty(t, res.Country, "lookup: %+v", res)
}
