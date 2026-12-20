package compile

import (
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/require"
)

func TestCompileOpenWrtScopeProjectionRegression(t *testing.T) {
	newInput := func() Input {
		return Input{Config: &model.Config{
			OpenWrtScope: &model.OpenWrtScope{
				Ingress: "br-scope", Group: "Scope", DNSListen: "192.0.2.1:10593",
				TCPPort: 10594, ReplyMark: 513,
			},
			Groups: []model.Group{
				{Name: "Ordinary", Target: "ordinary", Entries: []string{"outside.example", "10.40.0.5"}},
				{Name: "Scope", Target: "work", Entries: []string{
					"10.30.0.9", " *.Zulu.Example. # comment", "10.20.0.2/31",
					"omit.example", "10.40.0.5/24", "alpha.example", "10.20.0.1/31", "zulu.example",
				}, DisabledEntries: []string{"*.OMIT.example.", "10.40.0.0/24"}},
			},
		}}
	}
	wantProjection := func(guard ScopeGuard) compiledOpenWrtScope {
		return compiledOpenWrtScope{
			plan: netfilter.OpenWrtScopePlan{
				Ingress: "br-scope", DNSListen: netip.MustParseAddrPort("192.0.2.1:10593"),
				TCPPort: 10594, ReplyMark: 513,
				Destinations: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/30"), netip.MustParsePrefix("10.30.0.9/32")},
			},
			domains: []string{"zulu.example", "alpha.example", "zulu.example"},
			target:  "work",
			guard:   guard,
		}
	}
	overlaps := []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24"), netip.MustParsePrefix("10.20.0.1/32")}
	disabledPrefix := netip.MustParsePrefix("10.40.0.0/24")
	accepted := func() *netfilter.OpenWrtScopePlan {
		return &netfilter.OpenWrtScopePlan{
			Ingress:         "br-old",
			Destinations:    []netip.Prefix{netip.MustParsePrefix("10.91.0.0/24")},
			ExcludedSources: []netip.Prefix{netip.MustParsePrefix("192.0.2.8/32")},
		}
	}

	for _, tt := range []struct {
		name        string
		configure   func(*Input)
		guard       ScopeGuard
		noScope     bool
		topologyErr bool
		diagnostic  string
	}{
		{name: "unknown topology and disabled destinations", configure: func(in *Input) {
			in.ProtectedPrefixes = []netip.Prefix{disabledPrefix}
		}},
		{name: "eligible ingress", configure: func(in *Input) {
			in.IngressInterfaces = []string{"br-other", "br-scope"}
		}},
		{name: "omitted scope ignores topology", noScope: true, configure: func(in *Input) {
			in.Config.OpenWrtScope = nil
			in.IngressInterfaces, in.ScopeGuard = []string{}, ScopeGuardDropTCP
		}},
		{name: "missing group precedes topology", diagnostic: "openwrt_scope: missing scoped group", configure: func(in *Input) {
			in.Config.OpenWrtScope.Group = "Missing"
			in.IngressInterfaces = []string{}
		}},
		{name: "empty topology precedes explicit guard and malformed entry", topologyErr: true,
			diagnostic: `ingress "br-scope" is not an eligible IPv4 client interface`, configure: func(in *Input) {
				in.IngressInterfaces, in.ScopeGuard = []string{}, ScopeGuardDropTCP
				in.Config.Groups[1].Entries = []string{"123"}
			}},
		{name: "explicit guard requires acceptance before parsing entries", topologyErr: true,
			diagnostic: "cannot guard an unaccepted scope", configure: func(in *Input) {
				in.IngressInterfaces, in.ScopeGuard = []string{"br-scope"}, ScopeGuardKeepTCP
				in.Config.Groups[1].Entries = []string{"123"}
			}},
		{name: "first malformed entry precedes protected overlap",
			diagnostic: `openwrt_scope.group: not a domain, IP, or subnet: "123"`, configure: func(in *Input) {
				in.Config.Groups[1].Entries = append(in.Config.Groups[1].Entries, "123", "456")
				in.ProtectedPrefixes = overlaps
			}},
		{name: "protected overlap rejects new scope in protected-prefix order", topologyErr: true,
			diagnostic: "destination 10.30.0.9/32 overlaps protected prefix 10.30.0.0/24", configure: func(in *Input) {
				in.ProtectedPrefixes = overlaps
			}},
		{name: "accepted outage keeps TCP", guard: ScopeGuardKeepTCP, configure: func(in *Input) {
			in.IngressInterfaces, in.AcceptedScope = []string{"br-other"}, accepted()
		}},
		{name: "accepted outage preserves explicit drop", guard: ScopeGuardDropTCP, configure: func(in *Input) {
			in.IngressInterfaces, in.AcceptedScope, in.ScopeGuard = []string{}, accepted(), ScopeGuardDropTCP
		}},
		{name: "explicit keep works for eligible accepted ingress", guard: ScopeGuardKeepTCP, configure: func(in *Input) {
			in.IngressInterfaces, in.AcceptedScope, in.ScopeGuard = []string{"br-scope"}, accepted(), ScopeGuardKeepTCP
		}},
		{name: "accepted overlap overrides keep", guard: ScopeGuardDropTCP, configure: func(in *Input) {
			in.AcceptedScope, in.ScopeGuard, in.ProtectedPrefixes = accepted(), ScopeGuardKeepTCP, overlaps
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := newInput()
			tt.configure(&in)
			got, err := compileOpenWrtScope(in)
			if tt.diagnostic != "" {
				require.Nil(t, got, "want no scope and diagnostic %q (topology=%t)", tt.diagnostic, tt.topologyErr)
				require.ErrorContains(t, err, tt.diagnostic, "want diagnostic %q (topology=%t)", tt.diagnostic, tt.topologyErr)
				if tt.topologyErr {
					require.ErrorIs(t, err, ErrOpenWrtScopeTopology)
				} else {
					require.NotErrorIs(t, err, ErrOpenWrtScopeTopology)
				}
				return
			}
			if tt.noScope {
				require.NoError(t, err, "omitted scope returned an error")
				require.Nil(t, got, "omitted scope returned a plan")
				return
			}
			want := wantProjection(tt.guard)
			require.NoError(t, err)
			require.NotNil(t, got)
			require.Equal(t, want, *got, "scope")
		})
	}

	t.Run("no active entries yield nil domains and non-nil empty destinations", func(t *testing.T) {
		// The projection is characterized separately from model validation.
		in := newInput()
		in.Config.Groups[1].Disabled = true
		got, err := compileOpenWrtScope(in)
		want := wantProjection(ScopeGuardNone)
		want.domains, want.plan.Destinations = nil, []netip.Prefix{}
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Equal(t, want, *got, "empty scope")
	})

	t.Run("projection does not reorder or borrow inputs", func(t *testing.T) {
		in := newInput()
		in.AcceptedScope, in.ProtectedPrefixes = accepted(), append([]netip.Prefix(nil), overlaps...)
		got, err := compileOpenWrtScope(in)
		want := wantProjection(ScopeGuardDropTCP)
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Equal(t, want, *got, "scope")
		got.domains[0] = "changed.example"
		got.plan.Destinations[0] = disabledPrefix
		require.Equal(t, newInput().Config, in.Config, "compilation or changes to its result mutated the input")
		require.Equal(t, accepted(), in.AcceptedScope, "compilation or changes to its result mutated the input")
		require.Equal(t, overlaps, in.ProtectedPrefixes, "compilation or changes to its result mutated the input")
		again, err := compileOpenWrtScope(in)
		require.NoError(t, err)
		require.NotNil(t, again)
		require.Equal(t, want, *again, "recompiled scope")
	})
}
