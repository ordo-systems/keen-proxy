package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestDNSDestinationsApproval(t *testing.T) {
	const (
		local     = "192.0.2.10"
		other     = "192.0.2.11"
		public    = "udp://8.8.8.8"
		resolver  = "https://resolver.example"
		malformed = "%"
	)
	config := func(dns model.DNS) *model.Config { return &model.Config{DNS: dns} }
	direct := func(upstreams ...string) *model.Config {
		return config(model.DNS{Route: "direct", Upstreams: upstreams})
	}
	pinned := func(pin, unused string, upstreams ...string) *model.Config {
		next := direct(upstreams...)
		next.DNS.Bootstrap = map[string]string{"resolver.example": pin, "unused.example": unused}
		return next
	}
	tunnel := func(id, failure string, upstreams ...string) *model.Config {
		next := config(model.DNS{Route: "connection", Connection: id, Failure: failure, Upstreams: upstreams})
		next.Connections = []model.Connection{{ID: "primary"}, {ID: "backup"}}
		return next
	}
	changedProfile := tunnel("primary", "strict")
	changedProfile.Connections[0].Disabled = true
	fallback := func(route, endpoint, pin string) *model.Config {
		return config(model.DNS{Route: route, Fallback: endpoint, Bootstrap: map[string]string{"resolver.example": pin}})
	}
	udpFallback := func(endpoint, pin string) *model.Config {
		return config(model.DNS{Route: "direct", UDPFallback: endpoint, Bootstrap: map[string]string{"2001:db8::1": pin}})
	}
	for _, tc := range []struct {
		name         string
		before, next *model.Config
		want         error
	}{
		{"nil current and nil upstreams", nil, direct(), nil},
		{"nil current and empty upstreams", nil, config(model.DNS{Upstreams: []string{}}), nil},
		{"nil current allows a public upstream", nil, direct(public), nil},
		{"nil current denies an unapproved private upstream", nil, direct(local), ErrPanelAccess},
		{"new hostname without a pin is not automatically public", nil, direct(resolver), ErrPanelAccess},
		{"new hostname with a public pin is allowed", nil, pinned("8.8.8.8", "", resolver), nil},
		{"keep an applied hostname without a pin", direct(resolver), direct(resolver), nil},
		{"private identity uses its parsed transport and port", direct(local), direct("udp://" + local + ":53"), nil},
		{"a new private port requires approval", direct(local), direct("udp://" + local + ":54"), ErrPanelAccess},
		{"a new private transport requires approval", direct(local), direct("tls://" + local), ErrPanelAccess},
		{"a new DoH path on the same private address requires approval", pinned(local, "", resolver), pinned(local, "", resolver+"/other"), ErrPanelAccess},
		{"a new TLS hostname on the same private address requires approval", pinned(local, "", resolver),
			config(model.DNS{Upstreams: []string{"https://other.example"}, Bootstrap: map[string]string{"other.example": local}}), ErrPanelAccess},
		{"changing an effective private pin requires approval", pinned(local, "", resolver), pinned(other, "", resolver), ErrPanelAccess},
		{"changing an unused pin is allowed", pinned(local, local, resolver), pinned(local, other, resolver), nil},
		{"a pin can make a numeric public host private", direct(public),
			config(model.DNS{Upstreams: []string{public}, Bootstrap: map[string]string{"8.8.8.8": local}}), ErrPanelAccess},
		{"reorder, add and remove duplicate approved upstreams", direct(local, public, local, other), direct(other, other, local, public), nil},
		{"reordering does not hide an unapproved upstream", direct(local, public), direct(public, local, other), ErrPanelAccess},
		{"remove applied upstreams", direct(local), direct(), nil},
		{"skip malformed applied upstream and retain a later valid one", direct(malformed, local), direct(local), nil},
		{"reject malformed proposed upstream even if applied", direct(malformed, local), direct(local, malformed), ErrPanelAccess},
		{"nil current cannot supply an applied tunnel", nil, tunnel("primary", "strict"), ErrPanelAccess},
		{"cannot switch from direct to an unapplied DNS tunnel", direct(public), tunnel("primary", "strict", public), ErrPanelAccess},
		{"same tunnel allows retained upstream", tunnel("primary", "strict", local), tunnel("primary", "strict", local), nil},
		{"same tunnel allows order and multiplicity changes", tunnel("primary", "strict", local, public), tunnel("primary", "strict", public, local, local), nil},
		{"same tunnel denies a new public upstream", tunnel("primary", "strict", local), tunnel("primary", "strict", local, public), ErrPanelAccess},
		{"selecting a different applied tunnel requires approval", tunnel("primary", "strict"), tunnel("backup", "strict"), ErrPanelAccess},
		{"enabling direct failure requires approval", tunnel("primary", "strict"), tunnel("primary", "direct"), ErrPanelAccess},
		{"disabling direct failure also requires approval", tunnel("primary", "direct"), tunnel("primary", "strict"), ErrPanelAccess},
		{"retaining direct failure is allowed", tunnel("primary", "direct", local), tunnel("primary", "direct", local), nil},
		{"non-direct failure spellings are equivalent", tunnel("primary", ""), tunnel("primary", "strict"), nil},
		{"changed running tunnel profile requires approval", tunnel("primary", "strict"), changedProfile, ErrPanelAccess},
		{"leaving a tunnel allows a public resolver", tunnel("primary", "strict", local), direct(public), nil},
		{"leaving a tunnel does not grant its private resolver", tunnel("primary", "strict", local), direct(local), ErrPanelAccess},
		{"removing a legacy fallback is allowed", fallback("", "resolver.example:53", local), direct(), nil},
		{"a new legacy fallback is denied even if public", nil, fallback("", "8.8.8.8:53", ""), ErrPanelAccess},
		{"same legacy fallback allows equivalent port spelling", fallback("", "resolver.example:53", local), fallback("", "resolver.example:053", local), nil},
		{"changing legacy fallback pin requires approval", fallback("", "resolver.example:53", local), fallback("", "resolver.example:53", other), ErrPanelAccess},
		{"explicit route ignores an invalid legacy fallback", nil, fallback("direct", malformed, ""), nil},
		{"explicit route cannot grant the same fallback in legacy mode", fallback("direct", "resolver.example:53", local), fallback("", "resolver.example:53", local), ErrPanelAccess},
		{"invalid applied legacy fallback grants nothing", fallback("", malformed, ""), fallback("", "resolver.example:53", local), ErrPanelAccess},
		{"invalid proposed legacy fallback is denied", fallback("", "resolver.example:53", local), fallback("", malformed, ""), ErrPanelAccess},
		{"removing UDP fallback is allowed", udpFallback("[2001:db8::1]:53", local), direct(), nil},
		{"a new UDP fallback is denied even if public", nil, udpFallback("8.8.8.8:53", ""), ErrPanelAccess},
		{"same UDP fallback ignores bootstrap and IPv6 spelling", udpFallback("[2001:db8::1]:53", local), udpFallback("[2001:0db8:0::1]:53", other), nil},
		{"changing UDP fallback port requires approval", udpFallback("[2001:db8::1]:53", local), udpFallback("[2001:db8::1]:54", local), ErrPanelAccess},
		{"invalid applied UDP fallback grants nothing", udpFallback(malformed, ""), udpFallback("[2001:db8::1]:53", local), ErrPanelAccess},
		{"invalid proposed UDP fallback is denied", udpFallback("[2001:db8::1]:53", local), udpFallback(malformed, ""), ErrPanelAccess},
		{"equal invalid UDP fallbacks are denied", udpFallback(malformed, ""), udpFallback(malformed, ""), ErrPanelAccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := CheckDNSProbeAccess(RestrictPanelAccess(t.Context()), tc.before, tc.next)
			if tc.want == nil {
				require.NoError(t, got, "restricted DNS probe approval")
			} else {
				require.Equal(t, tc.want, got, "restricted DNS probe approval")
			}
		})
	}
}
