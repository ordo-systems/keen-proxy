package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestDirectSourceInventory(t *testing.T) {
	interfaces := []net.Interface{{Name: "eth3"}, {Name: "br0"}, {Name: "lo"}}
	addr := func(literal string) net.Addr {
		t.Helper()
		ip, prefix, err := net.ParseCIDR(literal)
		require.NoError(t, err)
		prefix.IP = ip
		return prefix
	}
	got, err := collectDirectSourceAddresses(func() ([]net.Interface, error) { return interfaces, nil }, func(link *net.Interface) ([]net.Addr, error) {
		switch link.Name {
		case "eth3":
			return []net.Addr{
				addr("192.0.2.90/24"), addr("192.0.2.78/24"), addr("fc00::90/64"),
				addr("192.0.2.78/24"), addr("fe80::1/64"), addr("ff02::1/128"),
				addr("::ffff:192.0.2.9/128"),
			}, nil
		case "br0":
			return []net.Addr{addr("10.0.0.1/24")}, nil
		default:
			return []net.Addr{addr("127.0.0.1/8"), addr("::1/128")}, nil
		}
	})
	want := []DirectSourceAddress{
		{Address: "10.0.0.1", Interface: "br0"},
		{Address: "192.0.2.78", Interface: "eth3"},
		{Address: "192.0.2.90", Interface: "eth3"},
		{Address: "fc00::90", Interface: "eth3"},
	}
	require.NoError(t, err)
	require.Equal(t, want, got, "inventory")
}

func TestDirectSourceInventoryPreservesInternalCause(t *testing.T) {
	cause := &net.OpError{Op: "internal address query", Net: "netlink", Err: syscall.ENOBUFS}
	cfg := &model.Config{Networks: []model.Network{{DirectSourceIPv4: "192.0.2.78"}}}
	for _, step := range []string{"list router interfaces", "interface index 7"} {
		t.Run(step, func(t *testing.T) {
			interfaces := func() ([]net.Interface, error) {
				if step == "list router interfaces" {
					return nil, cause
				}
				return []net.Interface{{Index: 7, Name: "eth3"}}, nil
			}
			_, err := collectDirectSourceAddresses(interfaces, func(*net.Interface) ([]net.Addr, error) {
				return nil, cause
			})
			require.ErrorIs(t, err, ErrDirectSourceInventory, "inventory discarded the cause")
			require.ErrorIs(t, err, cause, "inventory discarded the cause")
			require.ErrorIs(t, err, syscall.ENOBUFS, "inventory discarded the cause")
			require.ErrorContains(t, err, step, "inventory discarded the failed step")
			result := ValidateDirectSources(cfg, func() ([]DirectSourceAddress, error) { return nil, err })
			require.Equal(t, ErrDirectSourceInventory, result, "draft validation exposed the internal inventory error")
		})
	}
}

func TestDirectSourceApplyAndSavedRestart(t *testing.T) {
	holdMemoryLimit(t)
	path := filepath.Join(t.TempDir(), "config.yaml")
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	const address = "192.0.2.78"
	local := []DirectSourceAddress{{Address: address, Interface: "eth3"}}
	var inventoryErr error
	calls := 0
	d.readDirectSources = func() ([]DirectSourceAddress, error) {
		calls++
		return local, inventoryErr
	}
	cfg := quietConfig(t)
	require.NoError(t, d.Apply(t.Context(), cfg))
	st := d.Status(t.Context())
	require.Empty(t, st.DirectSources, "unconfigured status")
	require.Equal(t, 0, calls, "inventory calls")
	next := d.Config()
	next.Clients = []model.Client{{Name: "Device", MAC: "02:00:00:00:00:01", DirectSourceIPv4: address}}
	require.NoError(t, d.Apply(t.Context(), next))
	checkBinding := func(current *model.Config) {
		t.Helper()
		require.Len(t, current.Clients, 1, "source-only client policy not preserved: %+v", current.Clients)
		require.Equal(t, address, current.Clients[0].DirectSourceIPv4, "source-only client policy not preserved: %+v", current.Clients)
		require.Empty(t, current.Clients[0].Mode, "source-only client policy not preserved: %+v", current.Clients)
		require.Empty(t, current.Clients[0].Target, "source-only client policy not preserved: %+v", current.Clients)
	}
	local = nil
	status := d.Status(t.Context())
	require.True(t, status.Firewall, "removed source status firewall")
	require.Equal(t, []DirectSourceStatus{{Address: address, State: "unavailable"}}, status.DirectSources, "removed source status")
	bad := d.Config()
	bad.Clients[0].DirectSourceIPv4 = "192.0.2.67"
	err := d.Apply(t.Context(), bad)
	require.ErrorIs(t, err, ErrDirectSourceUnavailable, "Apply with nonlocal address")
	require.ErrorContains(t, err, "clients[0].direct_source_ipv4", "Apply with nonlocal address")
	checkBinding(d.Config())
	saved, err := configstore.Load(path)
	require.NoError(t, err)
	checkBinding(saved)
	d.shutdown()

	restarted := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(restarted.shutdown)
	restarted.readDirectSources = d.readDirectSources
	restarted.mu.Lock()
	blocked, err := restarted.startLocked(t.Context(), restarted.applyLocked)
	restarted.mu.Unlock()
	require.NoError(t, err, "saved startup with unavailable source")
	require.Nil(t, blocked, "saved startup with unavailable source")
	checkBinding(restarted.Config())
	inventoryErr = fmt.Errorf("%w: list router interfaces: %w", ErrDirectSourceInventory, syscall.ENOBUFS)
	require.Equal(t, ErrDirectSourceInventory, restarted.Apply(t.Context(), restarted.Config()), "Apply exposed an internal inventory error")
	entries := restarted.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	require.NotEmpty(t, entries, "Apply did not audit the safe inventory category")
	require.Equal(t, "Configuration rejected", entries[0].Action, "Apply did not audit the safe inventory category")
	require.Equal(t, ErrDirectSourceInventory.Error(), entries[0].Details, "Apply did not audit the safe inventory category")
	st = restarted.Status(t.Context())
	require.True(t, st.Firewall, "inventory failure status firewall")
	require.Equal(t, []DirectSourceStatus{{Address: address, State: "inventory_unavailable"}}, st.DirectSources, "inventory failure status")
	inventoryErr = nil
	local = []DirectSourceAddress{{Address: address, Interface: "eth3"}}
	st = restarted.Status(t.Context())
	require.True(t, st.Firewall, "restored source status firewall")
	require.Equal(t, []DirectSourceStatus{{Address: address, State: "available"}}, st.DirectSources, "restored source status")
}

func TestDirectSourceApplyRejectsConflictingPinnedClients(t *testing.T) {
	holdMemoryLimit(t)
	for _, order := range []string{"bound first", "system first"} {
		t.Run(order, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			d := newMemoryDaemon(t, path, &gateRunner{})
			t.Cleanup(d.shutdown)
			const source = "2001:db8::90"
			d.readDirectSources = func() ([]DirectSourceAddress, error) {
				return []DirectSourceAddress{{Address: source, Interface: "eth3"}}, nil
			}
			cfg := quietConfig(t)
			cfg.Networks = []model.Network{
				{Name: "Unrelated", CIDR: "203.0.113.0/24", Mode: model.ModeSplit},
				{Name: "First match", CIDR: "198.51.100.0/24", Mode: model.ModeSplit, DirectSourceIPv6: source},
				{Name: "Later match", CIDR: "198.51.100.0/25", Mode: model.ModeSplit},
			}
			cfg.Clients = []model.Client{
				{Name: "Inherits", MAC: "02:00:00:00:00:01", IP: "198.51.100.42"},
				{Name: "Overrides", MAC: "02:00:00:00:00:02", IP: "198.51.100.42", DirectSourceIPv6: "2001:0DB8::90"},
			}
			require.NoError(t, d.Apply(t.Context(), cfg), "Apply with equivalent source settings")
			accepted, draft := d.Config(), d.Config()
			draft.Clients[1].DirectSourceIPv6 = "system"
			if order == "system first" {
				slices.Reverse(draft.Clients)
			}
			err := d.Apply(t.Context(), draft)
			require.ErrorContains(t, err, "clients[1].ip", "Apply with conflicting pinned clients")
			require.ErrorContains(t, err, "Direct source", "Apply with conflicting pinned clients")
			current := d.Config()
			require.Equal(t, accepted.Revision, current.Revision, "rejected draft changed active config revision")
			require.Equal(t, accepted.Clients, current.Clients, "rejected draft changed active config clients")
			saved, err := configstore.Load(path)
			require.NoError(t, err)
			require.Equal(t, accepted.Clients, saved.Clients, "rejected draft changed saved routing clients")
			require.Equal(t, accepted.Networks, saved.Networks, "rejected draft changed saved routing networks")
		})
	}
}

type directSourceRollbackRunner struct {
	gateRunner
	nextError error
}

func (r *directSourceRollbackRunner) Run(ctx context.Context, input, name string, args ...string) error {
	if name == "iptables-restore" && r.nextError != nil {
		err := r.nextError
		r.nextError = nil
		return err
	}
	return r.gateRunner.Run(ctx, input, name, args...)
}

func TestDirectSourceRollbackPreservesUnavailablePreviousBinding(t *testing.T) {
	holdMemoryLimit(t)
	path := filepath.Join(t.TempDir(), "config.yaml")
	runner := &directSourceRollbackRunner{}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	const oldAddress, newAddress = "192.0.2.90", "192.0.2.78"
	local := oldAddress
	d.readDirectSources = func() ([]DirectSourceAddress, error) {
		return []DirectSourceAddress{{Address: local, Interface: "eth3"}}, nil
	}
	cfg := quietConfig(t)
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "198.51.100.0/24", Mode: model.ModeSplit, DirectSourceIPv4: oldAddress}}
	require.NoError(t, d.Apply(t.Context(), cfg))
	accepted := d.Config()
	local = newAddress
	change := accepted.Clone()
	change.Networks[0].DirectSourceIPv4 = newAddress
	firewallErr := errors.New("injected firewall install failure")
	runner.nextError = firewallErr
	require.ErrorIs(t, d.Apply(t.Context(), change), firewallErr, "Apply")
	st := d.Status(t.Context())
	require.True(t, st.Firewall, "rollback status firewall")
	require.Equal(t, accepted.Revision, st.ConfigRevision, "rollback status revision")
	require.Equal(t, []DirectSourceStatus{{Address: oldAddress, State: "unavailable"}}, st.DirectSources, "rollback status sources")
	saved, err := configstore.Load(path)
	require.NoError(t, err)
	for _, current := range []*model.Config{d.Config(), saved} {
		require.Len(t, current.Networks, 1, "failed draft replaced the previous binding: %+v", current.Networks)
		require.Equal(t, oldAddress, current.Networks[0].DirectSourceIPv4, "failed draft replaced the previous binding: %+v", current.Networks)
	}
}
