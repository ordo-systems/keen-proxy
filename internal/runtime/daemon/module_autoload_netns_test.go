//go:build linux && keenproxy_netns

package daemon

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

// Run only in the disposable namespace created by make integration.
func TestEnrolledTProxyRollbackPreservesExistingPolicyRoute(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	require.NoError(t, err)
	cfg.Intercept.UDPPort = uint16(udp.LocalAddr().(*net.UDPAddr).Port)
	udp.Close()
	path := writeSavedConfig(t, cfg)
	writeAutoloadFixture(t, path+".autoload-tproxy", "")
	route := tproxyRouteFor(cfg, cfg.LAN.IngressInterfaces())
	ip := func(args ...string) string {
		t.Helper()
		return runIP(t, args...)
	}
	t.Run("empty ingress preflight", func(t *testing.T) { checkEmptyIngressPreflight(t, route) })
	conflictTable := strconv.Itoa(route.Table + 1)
	policyRule := func(mark, mask uint32) []string {
		return []string{"priority", strconv.Itoa(netfilter.RulePriority), "fwmark", fmt.Sprintf("%#x/%#x", mark, mask), "lookup", conflictTable}
	}
	ip("-4", "route", "add", "local", "default", "dev", "lo", "table", conflictTable)
	// A same-priority rule whose mark cannot overlap must be left alone.
	disjoint := policyRule(route.Mark&(route.Mark-1), ^uint32(0))
	ip(append([]string{"-4", "rule", "add"}, disjoint...)...)
	require.NoError(t, route.Apply())
	beforeRule := ip("-4", "rule", "show")
	beforeRoutes := ip("-4", "route", "show", "table", "all")
	checkRouting := func(phase string) {
		t.Helper()
		rules, routes := ip("-4", "rule", "show"), ip("-4", "route", "show", "table", "all")
		require.Equal(t, beforeRule, rules, "%s changed preexisting routing rules", phase)
		require.Equal(t, beforeRoutes, routes, "%s changed preexisting routing table", phase)
	}
	runner := &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	loads := 0
	d.moduleAutoload = func(_ context.Context, feature string) (bool, error) {
		if feature != "tproxy" || loads != 0 {
			assert.Failf(t, "unexpected autoload", "unexpected firmware module autoload %q after %d loads", feature, loads)
			return false, nil
		}
		loads++
		return true, nil
	}
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyReady}
	}
	ctx := t.Context()
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	stop := sync.OnceFunc(d.shutdown)
	defer stop()
	require.NoError(t, err, "REDIRECT startup")
	require.Nil(t, blocked, "REDIRECT startup blocked")
	require.Equal(t, 1, loads, "REDIRECT startup autoload calls")
	applyMode := func(mode model.InterceptMode) error {
		cfg := d.Config()
		cfg.Intercept.Mode = mode
		return d.Apply(ctx, cfg)
	}
	checkConflict := func(description string) {
		t.Helper()
		rules := ip("-4", "rule", "show")
		require.ErrorContains(t, applyMode(model.InterceptTProxy), "conflicting policy rule", "TPROXY accepted %s", description)
		status := d.Status(ctx)
		require.Equal(t, string(model.InterceptRedirect), status.Mode, "%s did not preserve REDIRECT", description)
		require.True(t, status.Firewall, "%s did not preserve REDIRECT firewall", description)
		require.Equal(t, rules, ip("-4", "rule", "show"), "%s changed routing rules", description)
		require.Equal(t, beforeRoutes, ip("-4", "route", "show", "table", "all"), "%s changed routing table", description)
	}
	for _, mask := range []uint32{route.Mark, ^uint32(0)} {
		rule := policyRule(route.Mark, mask)
		ip(append([]string{"-4", "rule", "add"}, rule...)...)
		checkConflict(fmt.Sprintf("an overlapping lookup with mask %#x", mask))
		ip(append([]string{"-4", "rule", "del"}, rule...)...)
	}

	// Specify the action and the table independently so only the action
	// differs from the preexisting lookup rule.
	terminal := netlink.NewRule()
	terminal.Family = unix.AF_INET
	terminal.Priority = netfilter.RulePriority
	terminal.Mark, terminal.Mask, terminal.Table = route.Mark, &route.Mark, route.Table
	terminal.Type = unix.FR_ACT_UNREACHABLE
	require.NoError(t, netlink.RuleAdd(terminal), "add terminal policy rule")
	checkConflict("an unreachable rule with matching lookup metadata")
	require.NoError(t, netlink.RuleDel(terminal), "remove terminal policy rule")

	require.NoError(t, applyMode(model.InterceptTProxy), "first switch to TPROXY")
	checkRouting("first TPROXY apply")

	attempts := runner.attempts
	runner.onRestore = func() { runner.fail = runner.attempts == attempts }
	require.ErrorContains(t, applyMode(model.InterceptRedirect), "jump insertion failed", "wanted firewall failure on REDIRECT switch")
	status := d.Status(ctx)
	require.Equal(t, string(model.InterceptTProxy), status.Mode, "rollback did not restore TPROXY")
	require.True(t, status.Firewall, "rollback did not restore TPROXY firewall")
	checkRouting("rollback to TPROXY")
	require.NoError(t, applyMode(model.InterceptRedirect), "switch to REDIRECT")
	checkRouting("switch to REDIRECT")
	require.NoError(t, applyMode(model.InterceptTProxy), "switch back to TPROXY")
	stop()
	require.Equal(t, 1, loads, "live Apply attempted firmware module autoload")
	checkRouting("shutdown from TPROXY")
}

// runIP must receive the calling test's own t: FailNow is only valid on the
// goroutine running that test.
func runIP(t *testing.T, args ...string) string {
	t.Helper()
	data, err := exec.Command("ip", args...).CombinedOutput()
	require.NoError(t, err, "ip %v: %s", args, data)
	return string(data)
}

// checkEmptyIngressPreflight covers a legacy rule beside the rules of the lease
// that activation would release first, and beside a rule owned by someone else.
func checkEmptyIngressPreflight(t *testing.T, scoped netfilter.TProxyRoute) {
	ip := func(args ...string) string {
		t.Helper()
		return runIP(t, args...)
	}
	d := &Daemon{}
	empty := scoped
	empty.Interfaces = nil
	require.NoError(t, d.inspectCandidateRoute(empty), "no policy rules")

	release, err := d.acquireRouteLease(scoped)
	require.NoError(t, err)
	d.route, d.routeRelease = scoped, release
	t.Cleanup(func() { assert.NoError(t, release(), "release test lease") })
	ruleFor := func(action string, extra ...string) {
		t.Helper()
		ip(append([]string{"-4", "rule", action, "priority", strconv.Itoa(netfilter.RulePriority),
			"fwmark", fmt.Sprintf("%#x/%#x", scoped.Mark, scoped.Mark), "lookup", strconv.Itoa(scoped.Table)}, extra...)...)
	}
	ruleFor("add")
	before := ip("-4", "rule", "show")
	require.NoError(t, d.inspectCandidateRoute(empty), "legacy rule beside the current lease")
	// A failed reconciliation clears the recorded ingress but keeps the lease.
	d.route.Interfaces = nil
	require.NoError(t, d.inspectCandidateRoute(empty), "legacy rule after a failed reconciliation")
	d.routeRelease = nil
	require.ErrorContains(t, d.inspectCandidateRoute(empty), "cannot safely remove the unscoped policy rule", "stale lease was projected")
	d.routeRelease = release
	require.Equal(t, before, ip("-4", "rule", "show"), "preflight changed policy rules")

	ruleFor("add", "iif", "foreign-lan")
	before = ip("-4", "rule", "show")
	require.ErrorContains(t, d.inspectCandidateRoute(empty), "cannot safely remove the unscoped policy rule")
	require.Equal(t, before, ip("-4", "rule", "show"), "rejected preflight changed policy rules")
	ruleFor("del", "iif", "foreign-lan")
	require.NoError(t, release())
	ruleFor("del")
}
