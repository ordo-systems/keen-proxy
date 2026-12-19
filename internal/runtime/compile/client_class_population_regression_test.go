package compile

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestClientClassPopulation(t *testing.T) {
	t.Run("inline_order_and_membership", func(t *testing.T) {
		const (
			profileV4   = "clients-source-a062435a4136020d7d235d24d1d41bc96e342165c09d1d2be3388f686e677353"
			profileDual = "clients-source-f0538a615b594e4c93b5a4c326c1672bca4523b3ae7bb0d540d8ecd116cefac9"
			splitV4     = "clients-source-557919b47192971ddf18ee0bc4e82eb3c21874bf2e7ba7a68ce8db3176bdd588"
		)
		profile := model.NDMSProfile{ID: "selected-groups"}
		v4 := model.DirectSource{IPv4: "192.0.2.1"}
		dual := model.DirectSource{IPv4: "192.0.2.1", IPv6: "2001:db8::1"}
		base := []clientSourceClass{
			{tag: "clients-off", filename: "clients-off.json"},
			{tag: "clients-split", filename: "clients-split.json"},
			{tag: "clients-profile-1", filename: "clients-profile-1.json", profile: profile},
		}
		clients := []policy{
			{source: netip.MustParsePrefix("198.51.100.40/32"), mode: model.ModeSplit, class: "clients-profile-1", directSource: dual},
			{source: netip.MustParsePrefix("198.51.100.30/32"), mode: model.ModeSplit, class: "clients-profile-1", directSource: v4},
			{source: netip.MustParsePrefix("198.51.100.20/32"), mode: model.ModeSplit, directSource: v4},
			{source: netip.MustParsePrefix("198.51.100.10/32"), mode: model.ModeSplit, class: "clients-profile-1", directSource: v4},
			{source: netip.MustParsePrefix("198.51.100.50/32"), mode: model.ModeSplit, class: "clients-profile-1"},
		}
		d := &directRouting{}
		got, gotBases, err := d.populateClientClasses(base, clients, true)
		want := []clientSourceClass{
			{tag: splitV4, base: "clients-split", directSource: v4, sources: []string{"198.51.100.20/32"}},
			{tag: "clients-profile-1", filename: "clients-profile-1.json", profile: profile, sources: []string{"198.51.100.50/32"}},
			{tag: profileV4, base: "clients-profile-1", profile: profile, directSource: v4, sources: []string{"198.51.100.10/32", "198.51.100.30/32"}},
			{tag: profileDual, base: "clients-profile-1", profile: profile, directSource: dual, sources: []string{"198.51.100.40/32"}},
		}
		wantBases := map[string]string{
			splitV4: "clients-split", profileV4: "clients-profile-1", profileDual: "clients-profile-1",
		}
		if err != nil || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(gotBases, wantBases) {
			t.Errorf("inline classes = %+v, bases = %v, error = %v; want %+v, bases = %v", got, gotBases, err, want, wantBases)
		}
	})

	t.Run("watched_classes_own_their_output", func(t *testing.T) {
		base := []clientSourceClass{
			{tag: "clients-off", filename: "clients-off.json", sources: []string{"198.51.100.90/32", "198.51.100.80/32"}},
			{tag: "clients-split", filename: "clients-split.json"},
		}
		wantBase := []clientSourceClass{
			{tag: "clients-off", filename: "clients-off.json", sources: []string{"198.51.100.90/32", "198.51.100.80/32"}},
			{tag: "clients-split", filename: "clients-split.json"},
		}
		clients := []policy{
			{source: netip.MustParsePrefix("198.51.100.30/32"), mode: model.ModeOff},
			{source: netip.MustParsePrefix("198.51.100.10/32"), mode: model.ModeOff},
		}
		wantClients := append([]policy(nil), clients...)
		d := &directRouting{}
		got, bases, err := d.populateClientClasses(base, clients, false)
		want := []clientSourceClass{
			{tag: "clients-off", filename: "clients-off.json", sources: []string{"198.51.100.10/32", "198.51.100.30/32"}},
			{tag: "clients-split", filename: "clients-split.json"},
		}
		if err != nil || !reflect.DeepEqual(got, want) || bases != nil {
			t.Fatalf("watched classes = %+v, bases = %v, error = %v; want %+v, nil bases", got, bases, err, want)
		}
		got[0].sources[0] = "198.51.100.99/32"
		got[1].filename = "other.json"
		if !reflect.DeepEqual(base, wantBase) || !reflect.DeepEqual(clients, wantClients) {
			t.Errorf("caller inputs changed: base = %+v, clients = %+v", base, clients)
		}
	})

	t.Run("missing_base_rejects_all_output", func(t *testing.T) {
		base := []clientSourceClass{{tag: "clients-off", filename: "clients-off.json"}}
		clients := []policy{
			{source: netip.MustParsePrefix("198.51.100.10/32"), mode: model.ModeOff},
			{source: netip.MustParsePrefix("198.51.100.20/32"), mode: model.ModeSplit, directSource: model.DirectSource{IPv4: "192.0.2.1"}},
		}
		d := &directRouting{}
		got, bases, err := d.populateClientClasses(base, clients, true)
		if got != nil || bases != nil || err == nil || err.Error() != "missing compiled client routing class" {
			t.Errorf("missing base returned classes = %+v, bases = %v, error = %v; want no output and missing-class error", got, bases, err)
		}
	})
}
