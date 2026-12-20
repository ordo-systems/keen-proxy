package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/testutil"
	"github.com/stretchr/testify/require"
)

func TestScopeColdStartupListenerConflicts(t *testing.T) {
	iface, ip := scopeSocketTestInterface(t)
	probe := &netfilter.OpenWrtScopePlan{Ingress: iface.Name, TCPPort: freeTCPPort(t), ReplyMark: 12}
	if err := probeScopedTCP(t.Context(), probe, iface.Index); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOPROTOOPT) {
			t.Skipf("requires Linux transparent/mark socket support: %v", err)
		}
		require.NoError(t, err, "test socket preflight")
	}
	const (
		ordinaryTCP = iota
		ordinaryDNS
		scopedTCP
		scopedDNS
	)
	for _, tc := range []struct {
		name        string
		occupied    int
		wantBlocked bool
	}{
		{"scoped DNS", scopedDNS, true},
		{"scoped TCP", scopedTCP, true},
		{"ordinary DNS", ordinaryDNS, false},
		{"ordinary TCP", ordinaryTCP, false},
		{"active scope loses its DNS address", -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Reserve all TCP ports simultaneously and keep only the selected
			// conflict (the last range port for ordinary TCP).
			ordinaryBase, ordinary := testutil.ReserveTCPRange(t, 32)
			var sockets [4]net.Listener
			var ports [4]uint16
			sockets[ordinaryTCP], ports[ordinaryTCP] = ordinary[31], uint16(ordinaryBase)
			for i := range sockets {
				if i == ordinaryTCP {
					continue
				}
				ln, err := net.Listen("tcp4", "0.0.0.0:0")
				require.NoError(t, err)
				sockets[i] = ln
				ports[i] = uint16(ln.Addr().(*net.TCPAddr).Port)
				t.Cleanup(func() { _ = ln.Close() })
			}
			cfg := scopeRecoveryConfig(t, ports[scopedTCP])
			cfg.LAN.Interface, cfg.LAN.AdditionalInterfaces = iface.Name, nil
			cfg.Intercept.Mode = model.InterceptTProxy
			cfg.Intercept.TCPPort, cfg.Intercept.UDPPort = ports[ordinaryTCP], ports[ordinaryTCP]
			cfg.DNS.Listen = netip.AddrPortFrom(netip.IPv4Unspecified(), ports[ordinaryDNS]).String()
			cfg.OpenWrtScope.Ingress = iface.Name
			cfg.OpenWrtScope.DNSListen = netip.AddrPortFrom(ip, ports[scopedDNS]).String()
			runner := &scopeRecoveryRunner{}
			d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
			t.Cleanup(d.shutdown)
			d.opt.NativeOpenWrt = true
			d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
				return kmods.TProxyReadiness{State: kmods.TProxyReady}
			}
			d.readTopology = func(cfg *model.Config) (topology.Topology, error) {
				topology := topology.Topology{Ingress: topology.IngressSelection{Interfaces: cfg.LAN.IngressInterfaces()}}
				if cfg.OpenWrtScope != nil {
					topology.ScopeIfIndex = iface.Index
				}
				return topology, nil
			}
			managementReady := false
			d.opt.OnStartupBlocked = func() { managementReady = true }
			testutil.CloseTCPRange(ordinary[:31])
			for i, ln := range sockets {
				if i != tc.occupied {
					require.NoError(t, ln.Close())
				}
			}
			var activationErr error
			d.mu.Lock()
			blocked, err := d.startLocked(t.Context(), func(ctx context.Context, cfg *model.Config) error {
				activationErr = d.applyLocked(ctx, cfg)
				return activationErr
			})
			d.mu.Unlock()
			if tc.occupied == -1 {
				if errors.Is(err, errPolicyRouteAcquisition) && (errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)) {
					t.Skipf("active scope requires permission to install its TPROXY policy route: %v", err)
				}
				require.NoError(t, err, "scope did not start")
				require.Nil(t, blocked)
				require.False(t, managementReady)
				require.NotNil(t, d.dnsScoped)
				require.Equal(t, iface.Index, d.scopeBoundIfIndex)
				require.True(t, d.planOn)
				core, ordinaryDNS, detaches := d.eng.Generation(), d.dns, runner.detaches
				topology := d.topology
				topology.ScopeIfIndex = 0
				topology.ScopeUnavailable = "scoped DNS listen address is not assigned to ingress"
				_, ok := d.reconcileTopologyLocked(t.Context(), topology,
					func(context.Context, *netfilter.OpenWrtScopePlan, int) error {
						require.FailNow(t, "attempted to rebind scoped TCP while DNS was unavailable")
						return nil
					}, func() error {
						require.FailNow(t, "attempted to bind unavailable scoped DNS")
						return nil
					})
				require.True(t, ok, "guarding the scope disrupted an active TCP inlet or ordinary interception")
				require.True(t, d.planOn)
				require.True(t, d.plan.ScopeGuardOnly)
				require.Nil(t, d.dnsScoped)
				require.Equal(t, iface.Index, d.scopeBoundIfIndex)
				require.True(t, d.eng.Generation() == core)
				require.Same(t, ordinaryDNS, d.dns)
				require.Equal(t, detaches, runner.detaches)
				require.Contains(t, runner.nft, " drop", "scope did not drop traffic after losing its DNS address")
				require.NotContains(t, runner.nft, " tproxy to ")
				require.NotContains(t, runner.nft, " dnat to ")
				return
			}
			require.ErrorIs(t, activationErr, syscall.EADDRINUSE, "activation did not encounter the occupied port (startup: %v)", err)
			if !tc.wantBlocked {
				require.ErrorIs(t, err, syscall.EADDRINUSE, "unrelated listener failure was masked")
				require.Nil(t, blocked)
				require.False(t, managementReady)
				return
			}
			status := d.Status(t.Context())
			require.NoError(t, err, "scoped bind conflict did not allow management recovery")
			require.NotNil(t, blocked)
			require.True(t, managementReady)
			require.False(t, status.Firewall)
			require.Empty(t, status.DNS)
			require.Equal(t, openWrtScopeUnavailable, status.OpenWrtScope)
			require.Zero(t, runner.applyCalls)
			// Recover from the saved configuration through the normal Apply path
			// without changing routes or releasing the conflicting listener.
			draft := d.Config()
			draft.OpenWrtScope = nil
			draft.Intercept.Mode = model.InterceptRedirect
			require.NoError(t, d.Apply(t.Context(), draft), "recover routing without the scope")
			status = d.Status(t.Context())
			require.True(t, status.Firewall, "management recovery did not restore ordinary routing")
			require.NotEmpty(t, status.DNS)
			require.False(t, d.TProxyReadiness(t.Context()).StartupBlocked)
		})
	}
}

func scopeSocketTestInterface(t *testing.T) (net.Interface, netip.Addr) {
	t.Helper()
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		require.NoError(t, err)
		for _, addr := range addrs {
			p, err := netip.ParsePrefix(addr.String())
			if err == nil && p.Addr().Is4() && p.Addr().IsGlobalUnicast() {
				return iface, p.Addr()
			}
		}
	}
	t.Skip("requires a local non-loopback IPv4 address")
	return net.Interface{}, netip.Addr{}
}
