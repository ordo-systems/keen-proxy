//go:build linux

package netfilter

import (
	"errors"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// kernelRules models the policy rule list for one mark, table and priority:
// adding appends, and deleting without an interface removes the first entry,
// whichever interface it names. An empty string is the legacy unscoped rule.
type kernelRules struct {
	routingFixture
	names   []string
	failAdd string
	failDel map[string]error
}

func (k *kernelRules) dumpIPv4Rules(visit func([]byte) bool) error {
	for _, name := range k.names {
		data := policyRuleMessage(unix.FR_ACT_TO_TBL, 120, 0x2000, 0x2000, RulePriority)
		if name != "" {
			data = append(data, ingressAttr(name).Serialize()...)
		}
		if !visit(data) {
			return nil
		}
	}
	return k.routingFixture.dumpIPv4Rules(visit)
}

func (k *kernelRules) RuleAdd(rule *netlink.Rule) error {
	k.calls = append(k.calls, "add rule "+rule.IifName)
	if rule.IifName == k.failAdd {
		return unix.EPERM
	}
	if slices.Contains(k.names, rule.IifName) {
		return unix.EEXIST
	}
	k.names = append(k.names, rule.IifName)
	return nil
}

func (k *kernelRules) RuleDel(rule *netlink.Rule) error {
	k.calls = append(k.calls, "delete rule "+rule.IifName)
	if err := k.failDel[rule.IifName]; err != nil {
		return err
	}
	i := 0
	if rule.IifName != "" {
		i = slices.Index(k.names, rule.IifName)
	}
	if i < 0 || i >= len(k.names) {
		return unix.ENOENT
	}
	k.names = slices.Delete(k.names, i, i+1)
	return nil
}

func (k *kernelRules) RouteAdd(route *netlink.Route) error {
	k.calls = append(k.calls, "add route")
	if len(k.routes) != 0 {
		return unix.EEXIST
	}
	k.routes = []netlink.Route{*route}
	return nil
}

func (k *kernelRules) RouteReplace(route *netlink.Route) error {
	k.routes = []netlink.Route{*route}
	return nil
}

func (k *kernelRules) RouteDel(*netlink.Route) error {
	k.calls = append(k.calls, "delete route")
	if len(k.routes) == 0 {
		return unix.ESRCH
	}
	k.routes = nil
	return nil
}

func multiLANRoute() (TProxyRoute, *netlink.Route) {
	return TProxyRoute{Mark: 0x2000, Table: 120, Interfaces: []string{"br2", "br0"}},
		&netlink.Route{Table: 120, LinkIndex: 1, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}
}

func TestTProxyRouteScopesEveryIngress(t *testing.T) {
	p, rt := multiLANRoute()
	requireReady := func(t *testing.T, k *kernelRules, want bool) {
		t.Helper()
		ready, err := p.ready(k, rt)
		require.NoError(t, err)
		require.Equal(t, want, ready)
	}

	t.Run("acquire and release", func(t *testing.T) {
		k := &kernelRules{}
		require.NoError(t, p.preflight(k, rt, nil))
		requireReady(t, k, false)
		lease, err := p.acquire(k, rt)
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"br0", "br2"}, k.names)
		requireReady(t, k, true)
		k.names = []string{"br0"}
		requireReady(t, k, false)
		require.NoError(t, lease.Release(), "a rule already removed elsewhere is not a failure")
		require.Empty(t, k.names)
		require.Empty(t, k.routes)
	})
	t.Run("borrowed rule survives release", func(t *testing.T) {
		k := &kernelRules{names: []string{"br2", "br9"}}
		lease, err := p.acquire(k, rt)
		require.NoError(t, err)
		require.Equal(t, []string{"br2", "br9", "br0"}, k.names)
		require.NoError(t, lease.Release())
		require.Equal(t, []string{"br2", "br9"}, k.names)
	})
	t.Run("partial failure rolls back", func(t *testing.T) {
		k := &kernelRules{failAdd: "br2"}
		lease, err := p.acquire(k, rt)
		require.ErrorIs(t, err, unix.EPERM)
		require.Nil(t, lease)
		require.Empty(t, k.names)
		require.Empty(t, k.routes)
	})
	t.Run("failed rollback returns the residual lease", func(t *testing.T) {
		failure := errors.New("synthetic rule deletion failure")
		k := &kernelRules{failAdd: "br2", failDel: map[string]error{"br0": failure}}
		lease, err := p.acquire(k, rt)
		require.ErrorIs(t, err, unix.EPERM)
		require.ErrorIs(t, err, failure)
		require.NotNil(t, lease, "residual ownership was lost")
		require.Equal(t, []string{"br0"}, k.names)
		k.failDel = nil
		require.NoError(t, lease.Release())
		require.Empty(t, k.names)
		require.Empty(t, k.routes)
	})
	t.Run("release retries only the retained rule", func(t *testing.T) {
		k := &kernelRules{}
		lease, err := p.acquire(k, rt)
		require.NoError(t, err)
		failure := errors.New("synthetic rule deletion failure")
		k.failDel = map[string]error{"br0": failure}
		require.ErrorIs(t, lease.Release(), failure)
		require.Equal(t, []string{"br0"}, k.names)
		k.failDel = nil
		k.names = append(k.names, "br2") // Recreated by another owner after our deletion.
		require.NoError(t, lease.Release())
		require.Equal(t, []string{"br2"}, k.names)
	})
	t.Run("preflight projects every retiring rule", func(t *testing.T) {
		k := &kernelRules{}
		lease, err := p.acquire(k, rt)
		require.NoError(t, err)
		next := TProxyRoute{Mark: 0x6000, Table: 120, Interfaces: p.Interfaces}
		require.ErrorContains(t, next.preflight(k, rt, nil), "conflicting policy rule")
		require.NoError(t, next.preflight(k, rt, lease))
		require.Len(t, k.names, 2, "preflight changed rules")
	})
}

func TestTProxyRouteRejectsUnscopableIngress(t *testing.T) {
	_, rt := multiLANRoute()
	const missing, loopback = "requires at least one ingress interface", `cannot use loopback interface "lo"`
	for _, tc := range []struct {
		names []string
		want  string
	}{
		{nil, missing}, {[]string{""}, missing},
		{[]string{"lo"}, loopback}, {[]string{"br0", " lo "}, loopback},
	} {
		p, want := TProxyRoute{Mark: 0x2000, Table: 120, Interfaces: tc.names}, tc.want
		k := &kernelRules{}
		_, err := p.ready(k, rt)
		assert.ErrorContains(t, err, want)
		assert.ErrorContains(t, p.preflight(k, rt, nil), want)
		_, err = p.acquire(k, rt)
		assert.ErrorContains(t, err, want)
		assert.ErrorContains(t, p.apply(k, rt), want)
		assert.Empty(t, k.names)
		assert.Empty(t, k.routes)
	}
}

func TestTProxyRouteReplacesLegacyUnscopedRule(t *testing.T) {
	p, rt := multiLANRoute()

	t.Run("migrates a rule left by an older release", func(t *testing.T) {
		k := &kernelRules{names: []string{""}}
		require.NoError(t, p.preflight(k, rt, nil))
		require.Equal(t, []string{""}, k.names, "preflight changed rules")
		_, err := p.ready(k, rt)
		require.ErrorContains(t, err, "conflicting policy rule")
		_, err = p.acquire(k, rt)
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"br0", "br2"}, k.names)
	})
	t.Run("refuses when a scoped rule exists in either order", func(t *testing.T) {
		for _, names := range [][]string{{"br0", ""}, {"", "br0"}, {"br9", ""}, {"", "br9"}} {
			k := &kernelRules{names: slices.Clone(names)}
			const want = "cannot safely remove the unscoped policy rule"
			require.ErrorContains(t, p.preflight(k, rt, nil), want)
			_, err := p.acquire(k, rt)
			require.ErrorContains(t, err, want)
			require.ErrorContains(t, p.apply(k, rt), want)
			require.Equal(t, names, k.names)
			require.Empty(t, k.routes, "refused migration changed the routing table")
		}
	})
	t.Run("failed deletion adds nothing", func(t *testing.T) {
		k := &kernelRules{names: []string{""}, failDel: map[string]error{"": unix.EPERM}}
		_, err := p.acquire(k, rt)
		require.ErrorIs(t, err, unix.EPERM)
		require.Equal(t, []string{""}, k.names)
		require.Empty(t, k.routes)
	})
	t.Run("foreign unscoped rules stay conflicts", func(t *testing.T) {
		for _, foreign := range [][]byte{
			policyRuleMessage(unix.FR_ACT_TO_TBL, 121, 0x2000, 0x2000, RulePriority),
			policyRuleMessage(unix.FR_ACT_PROHIBIT, 120, 0x2000, 0x2000, RulePriority),
		} {
			k := &kernelRules{routingFixture: routingFixture{rules: [][]byte{foreign}}}
			require.ErrorContains(t, p.preflight(k, rt, nil), "conflicting policy rule")
			_, err := p.acquire(k, rt)
			require.ErrorContains(t, err, "conflicting policy rule")
			require.Empty(t, k.names)
		}
	})
	t.Run("apply and remove", func(t *testing.T) {
		k := &kernelRules{names: []string{""}}
		require.NoError(t, p.apply(k, rt))
		require.NoError(t, p.apply(k, rt), "repeated apply")
		require.ElementsMatch(t, []string{"br0", "br2"}, k.names)
		k.names = append([]string{""}, k.names...)
		require.NoError(t, p.remove(k, rt))
		require.Empty(t, k.names)
		require.Empty(t, k.routes)
		require.NoError(t, p.remove(k, rt), "repeated remove")
		k.names = []string{"", "br0", "br9"}
		require.ErrorContains(t, p.remove(k, rt), "cannot safely remove the unscoped policy rule")
		require.Equal(t, []string{"", "br9"}, k.names, "removal must not guess between remaining rules")
	})
}

func TestRemoveLegacyRulesWithoutIngress(t *testing.T) {
	p, rt := multiLANRoute()
	p.Interfaces = nil
	t.Run("retires every copy and keeps routes", func(t *testing.T) {
		k := &kernelRules{names: []string{"", ""}, routingFixture: routingFixture{routes: []netlink.Route{*rt}}}
		require.NoError(t, p.removeLegacyRules(k))
		require.Empty(t, k.names)
		require.NoError(t, p.removeLegacyRules(k), "repeated retirement")
		require.Equal(t, []string{"delete rule ", "delete rule "}, k.calls)
	})
	t.Run("refuses beside a scoped rule", func(t *testing.T) {
		for _, names := range [][]string{{"br0", ""}, {"", "br0"}} {
			k := &kernelRules{names: slices.Clone(names)}
			require.ErrorContains(t, p.removeLegacyRules(k), "cannot safely remove the unscoped policy rule")
			require.Equal(t, names, k.names)
			require.Empty(t, k.calls)
		}
	})
	t.Run("ignores scoped and foreign rules", func(t *testing.T) {
		foreign := policyRuleMessage(unix.FR_ACT_TO_TBL, 121, 0x2000, 0x2000, RulePriority)
		k := &kernelRules{names: []string{"br0"}, routingFixture: routingFixture{rules: [][]byte{foreign}}}
		require.NoError(t, p.removeLegacyRules(k))
		require.Empty(t, k.calls)
	})
}

func TestPreflightLegacyRetirementWithoutIngress(t *testing.T) {
	p, rt := multiLANRoute()
	leased := p
	p.Interfaces = nil
	const ambiguous = "cannot safely remove the unscoped policy rule"
	for _, tc := range []struct {
		name  string
		names []string
		lease bool // acquire br0 and br2 first, then replace the rules with names
		want  string
	}{
		{name: "no rules"},
		{name: "legacy copies", names: []string{"", ""}},
		{name: "scoped rules without a legacy rule", names: []string{"br0", "br9"}},
		{name: "legacy before a foreign scoped rule", names: []string{"", "br9"}, want: ambiguous},
		{name: "legacy after a foreign scoped rule", names: []string{"br9", ""}, want: ambiguous},
		{name: "scoped rules of a retiring lease", names: []string{"br0", "", "br2"}, lease: true},
		{name: "foreign rule beside a retiring lease", names: []string{"br0", "", "br2", "br9"}, lease: true, want: ambiguous},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &kernelRules{}
			var retiring *TProxyRouteLease
			if tc.lease {
				var err error
				retiring, err = leased.acquire(k, rt)
				require.NoError(t, err)
			}
			k.names, k.calls = slices.Clone(tc.names), nil
			for range 2 { // Projection must not consume the lease's own rules.
				err := p.preflightLegacyRetirement(k, retiring)
				if tc.want == "" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, "ip rule fwmark 0x2000: "+tc.want)
				}
			}
			require.Equal(t, tc.names, k.names, "preflight changed rules")
			require.Empty(t, k.calls)
			if tc.lease {
				require.Len(t, retiring.rules, 2, "preflight changed lease ownership")
			}
		})
	}
}

// errAmbiguousLegacy selects the message check for an error without a sentinel.
var errAmbiguousLegacy = errors.New("ambiguous legacy rule")

func TestTProxyRouteLeaseReconcile(t *testing.T) {
	base, rt := multiLANRoute()
	scoped := func(names ...string) TProxyRoute {
		return TProxyRoute{Mark: base.Mark, Table: base.Table, Interfaces: names}
	}
	failure := errors.New("synthetic rule deletion failure")
	for _, tc := range []struct {
		name      string
		existing  []string // rules present before acquisition
		from, to  []string
		drift     func(*kernelRules)
		wantErr   error
		wantCalls []string
		wantRules []string // after reconciliation
		wantLeft  []string // after the lease is released
	}{
		{name: "removes only the excluded ingress", from: []string{"br0", "lan78", "br2"}, to: []string{"br0", "br2"},
			wantCalls: []string{"delete rule lan78"}, wantRules: []string{"br0", "br2"}},
		{name: "adds only the new ingress", from: []string{"br0"}, to: []string{"br0", "br2"},
			wantCalls: []string{"add rule br2"}, wantRules: []string{"br0", "br2"}},
		{name: "adds before removing", from: []string{"br0", "lan78"}, to: []string{"br0", "br2"},
			wantCalls: []string{"add rule br2", "delete rule lan78"}, wantRules: []string{"br0", "br2"}},
		{name: "failed addition keeps the old ingress", from: []string{"br0", "lan78"}, to: []string{"br0", "br2"},
			drift: func(k *kernelRules) { k.failAdd = "br2" }, wantErr: unix.EPERM,
			wantCalls: []string{"add rule br2"}, wantRules: []string{"br0", "lan78"}},
		{name: "failed addition rolls back earlier additions", from: []string{"br0"}, to: []string{"br0", "br2", "br3"},
			drift: func(k *kernelRules) { k.failAdd = "br3" }, wantErr: unix.EPERM,
			wantCalls: []string{"add rule br2", "add rule br3", "delete rule br2"}, wantRules: []string{"br0"}},
		{name: "borrows an existing rule", existing: []string{"br2"}, from: []string{"br0"}, to: []string{"br0", "br2"},
			wantRules: []string{"br0", "br2"}, wantLeft: []string{"br2"}},
		{name: "keeps a borrowed rule that is no longer wanted", existing: []string{"br2"}, from: []string{"br0", "br2"}, to: []string{"br0"},
			wantRules: []string{"br0", "br2"}, wantLeft: []string{"br2"}},
		{name: "restores lost objects", from: []string{"br0", "br2"}, to: []string{"br0", "br2"},
			drift:     func(k *kernelRules) { k.names, k.routes = []string{"br2"}, nil },
			wantCalls: []string{"add route", "add rule br0"}, wantRules: []string{"br0", "br2"}},
		{name: "refuses an ambiguous legacy rule", from: []string{"br0"}, to: []string{"br0", "br2"},
			drift:   func(k *kernelRules) { k.names = append(k.names, "") },
			wantErr: errAmbiguousLegacy, wantRules: []string{"br0", ""}, wantLeft: []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &kernelRules{names: slices.Clone(tc.existing)}
			lease, err := scoped(tc.from...).acquire(k, rt)
			require.NoError(t, err)
			if tc.drift != nil {
				tc.drift(k)
			}
			k.calls = nil
			err = lease.reconcile(scoped(tc.to...), rt)
			switch tc.wantErr {
			case nil:
				require.NoError(t, err)
			case errAmbiguousLegacy:
				require.ErrorContains(t, err, "cannot safely remove the unscoped policy rule")
			default:
				require.ErrorIs(t, err, tc.wantErr)
			}
			require.Equal(t, tc.wantCalls, k.calls)
			require.ElementsMatch(t, tc.wantRules, k.names)
			require.Len(t, k.routes, 1)
			require.NoError(t, lease.Release())
			require.ElementsMatch(t, tc.wantLeft, k.names)
			require.Empty(t, k.routes, "lost ownership of the local route")
		})
	}
	t.Run("failed deletion is retried", func(t *testing.T) {
		k := &kernelRules{failDel: map[string]error{"lan78": failure}}
		lease, err := scoped("br0", "lan78").acquire(k, rt)
		require.NoError(t, err)
		require.ErrorIs(t, lease.reconcile(scoped("br0"), rt), failure)
		require.Equal(t, []string{"br0", "lan78"}, k.names)
		k.failDel = nil
		require.NoError(t, lease.reconcile(scoped("br0"), rt))
		require.Equal(t, []string{"br0"}, k.names)
	})
	t.Run("rejects another policy or unusable ingress", func(t *testing.T) {
		k := &kernelRules{}
		lease, err := scoped("br0").acquire(k, rt)
		require.NoError(t, err)
		k.calls = nil
		for _, target := range []TProxyRoute{
			scoped(), scoped("lo"),
			{Mark: 0x4000, Table: base.Table, Interfaces: []string{"br0"}},
			{Mark: base.Mark, Table: 121, Interfaces: []string{"br0"}},
		} {
			require.Error(t, lease.reconcile(target, rt), "%+v", target)
		}
		require.Empty(t, k.calls)
		require.Equal(t, []string{"br0"}, k.names)
	})
}
