package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/testutil"
)

func TestScopeColdStartupListenerConflicts(t *testing.T) {
	iface, ip := scopeSocketTestInterface(t)
	probe := &netfilter.OpenWrtScopePlan{Ingress: iface.Name, TCPPort: freeTCPPort(t), ReplyMark: 12}
	if err := probeScopedTCP(t.Context(), probe, iface.Index); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOPROTOOPT) {
			t.Skipf("requires Linux transparent/mark socket support: %v", err)
		}
		t.Fatalf("test socket preflight: %v", err)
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
				if err != nil {
					t.Fatal(err)
				}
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
					if err := ln.Close(); err != nil {
						t.Fatal(err)
					}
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
				if err != nil || blocked != nil || managementReady || d.dnsScoped == nil ||
					d.scopeBoundIfIndex != iface.Index || !d.planOn {
					t.Fatalf("scope did not start: blocked=%t ready=%t err=%v", blocked != nil, managementReady, err)
				}
				core, ordinaryDNS, detaches := d.eng.Generation(), d.dns, runner.detaches
				topology := d.topology
				topology.ScopeIfIndex = 0
				topology.ScopeUnavailable = "scoped DNS listen address is not assigned to ingress"
				_, ok := d.reconcileTopologyLocked(t.Context(), topology,
					func(context.Context, *netfilter.OpenWrtScopePlan, int) error {
						t.Fatal("attempted to rebind scoped TCP while DNS was unavailable")
						return nil
					}, func() error {
						t.Fatal("attempted to bind unavailable scoped DNS")
						return nil
					})
				if !ok || !d.planOn || !d.plan.ScopeGuardOnly || d.dnsScoped != nil ||
					d.scopeBoundIfIndex != iface.Index || d.eng.Generation() != core ||
					d.dns != ordinaryDNS || runner.detaches != detaches {
					t.Fatal("guarding the scope disrupted an active TCP inlet or ordinary interception")
				}
				if !strings.Contains(runner.nft, " drop") || strings.Contains(runner.nft, " tproxy to ") ||
					strings.Contains(runner.nft, " dnat to ") {
					t.Fatalf("scope continued to intercept traffic after losing its DNS address:\n%s", runner.nft)
				}
				return
			}
			if !errors.Is(activationErr, syscall.EADDRINUSE) {
				t.Fatalf("activation did not encounter the occupied port: %v (startup: %v)", activationErr, err)
			}
			if !tc.wantBlocked {
				if !errors.Is(err, syscall.EADDRINUSE) || blocked != nil || managementReady {
					t.Fatalf("unrelated listener failure was masked: blocked=%t ready=%t err=%v", blocked != nil, managementReady, err)
				}
				return
			}
			status := d.Status(t.Context())
			if err != nil || blocked == nil || !managementReady || status.Firewall || status.DNS != "" ||
				status.OpenWrtScope != openWrtScopeUnavailable || runner.applyCalls != 0 {
				t.Fatalf("scoped bind conflict did not allow management recovery: blocked=%t ready=%t err=%v status=%+v",
					blocked != nil, managementReady, err, status)
			}
			// Recover from the saved configuration through the normal Apply path
			// without changing routes or releasing the conflicting listener.
			draft := d.Config()
			draft.OpenWrtScope = nil
			draft.Intercept.Mode = model.InterceptRedirect
			if err := d.Apply(t.Context(), draft); err != nil {
				t.Fatalf("recover routing without the scope: %v", err)
			}
			if status := d.Status(t.Context()); !status.Firewall || status.DNS == "" || d.TProxyReadiness(t.Context()).StartupBlocked {
				t.Fatalf("management recovery did not restore ordinary routing: %+v", status)
			}
		})
	}
}

func scopeSocketTestInterface(t *testing.T) (net.Interface, netip.Addr) {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			t.Fatal(err)
		}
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
