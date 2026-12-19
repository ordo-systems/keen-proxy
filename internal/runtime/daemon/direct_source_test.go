package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDirectSourceInventory(t *testing.T) {
	interfaces := []net.Interface{{Name: "eth3"}, {Name: "br0"}, {Name: "lo"}}
	addr := func(literal string) net.Addr {
		t.Helper()
		ip, prefix, err := net.ParseCIDR(literal)
		if err != nil {
			t.Fatal(err)
		}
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
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("inventory = %+v, %v; want %+v", got, err, want)
	}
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
			if !errors.Is(err, ErrDirectSourceInventory) || !errors.Is(err, cause) || !errors.Is(err, syscall.ENOBUFS) ||
				!strings.Contains(err.Error(), step) {
				t.Fatalf("inventory discarded the cause or failed step: %v", err)
			}
			result := ValidateDirectSources(cfg, func() ([]DirectSourceAddress, error) { return nil, err })
			if result != ErrDirectSourceInventory {
				t.Fatalf("draft validation exposed the internal inventory error: %v", result)
			}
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
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if st := d.Status(t.Context()); len(st.DirectSources) != 0 || calls != 0 {
		t.Fatalf("unconfigured status = %+v after %d inventory calls", st.DirectSources, calls)
	}
	next := d.Config()
	next.Clients = []model.Client{{Name: "Device", MAC: "02:00:00:00:00:01", DirectSourceIPv4: address}}
	if err := d.Apply(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	checkBinding := func(current *model.Config) {
		t.Helper()
		if len(current.Clients) != 1 || current.Clients[0].DirectSourceIPv4 != address ||
			current.Clients[0].Mode != "" || current.Clients[0].Target != "" {
			t.Fatalf("source-only client policy not preserved: %+v", current.Clients)
		}
	}
	local = nil
	status := d.Status(t.Context())
	if !status.Firewall || !slices.Equal(status.DirectSources, []DirectSourceStatus{{Address: address, State: "unavailable"}}) {
		t.Fatalf("removed source status = %+v, firewall = %v", status.DirectSources, status.Firewall)
	}
	bad := d.Config()
	bad.Clients[0].DirectSourceIPv4 = "192.0.2.67"
	if err := d.Apply(t.Context(), bad); !errors.Is(err, ErrDirectSourceUnavailable) ||
		!strings.Contains(err.Error(), "clients[0].direct_source_ipv4") {
		t.Fatalf("Apply with nonlocal address returned %v", err)
	}
	checkBinding(d.Config())
	saved, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	checkBinding(saved)
	d.shutdown()

	restarted := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(restarted.shutdown)
	restarted.readDirectSources = d.readDirectSources
	restarted.mu.Lock()
	blocked, err := restarted.startLocked(t.Context(), restarted.applyLocked)
	restarted.mu.Unlock()
	if err != nil || blocked != nil {
		t.Fatalf("saved startup with unavailable source returned blocked=%t error=%v", blocked != nil, err)
	}
	checkBinding(restarted.Config())
	inventoryErr = fmt.Errorf("%w: list router interfaces: %w", ErrDirectSourceInventory, syscall.ENOBUFS)
	if err := restarted.Apply(t.Context(), restarted.Config()); err != ErrDirectSourceInventory {
		t.Fatalf("Apply exposed an internal inventory error: %v", err)
	}
	entries := restarted.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if len(entries) == 0 || entries[0].Action != "Configuration rejected" || entries[0].Details != ErrDirectSourceInventory.Error() {
		t.Fatalf("Apply did not audit the safe inventory category: %+v", entries)
	}
	if st := restarted.Status(t.Context()); !st.Firewall ||
		!slices.Equal(st.DirectSources, []DirectSourceStatus{{Address: address, State: "inventory_unavailable"}}) {
		t.Fatalf("inventory failure status = %+v, firewall = %v", st.DirectSources, st.Firewall)
	}
	inventoryErr = nil
	local = []DirectSourceAddress{{Address: address, Interface: "eth3"}}
	if st := restarted.Status(t.Context()); !st.Firewall ||
		!slices.Equal(st.DirectSources, []DirectSourceStatus{{Address: address, State: "available"}}) {
		t.Fatalf("restored source status = %+v, firewall = %v", st.DirectSources, st.Firewall)
	}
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
			if err := d.Apply(t.Context(), cfg); err != nil {
				t.Fatalf("Apply with equivalent source settings: %v", err)
			}
			accepted, draft := d.Config(), d.Config()
			draft.Clients[1].DirectSourceIPv6 = "system"
			if order == "system first" {
				slices.Reverse(draft.Clients)
			}
			if err := d.Apply(t.Context(), draft); err == nil || !strings.Contains(err.Error(), "clients[1].ip") ||
				!strings.Contains(err.Error(), "Direct source") {
				t.Fatalf("Apply with conflicting pinned clients returned %v", err)
			}
			current := d.Config()
			if current.Revision != accepted.Revision || !slices.Equal(current.Clients, accepted.Clients) {
				t.Fatalf("rejected draft changed active config: revision %q, clients %+v", current.Revision, current.Clients)
			}
			saved, err := configstore.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(saved.Clients, accepted.Clients) || !slices.Equal(saved.Networks, accepted.Networks) {
				t.Fatalf("rejected draft changed saved routing: clients %+v, networks %+v", saved.Clients, saved.Networks)
			}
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
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	accepted := d.Config()
	local = newAddress
	change := accepted.Clone()
	change.Networks[0].DirectSourceIPv4 = newAddress
	firewallErr := errors.New("injected firewall install failure")
	runner.nextError = firewallErr
	if err := d.Apply(t.Context(), change); !errors.Is(err, firewallErr) {
		t.Fatalf("Apply returned %v, want injected firewall failure", err)
	}
	if st := d.Status(t.Context()); !st.Firewall || st.ConfigRevision != accepted.Revision ||
		!slices.Equal(st.DirectSources, []DirectSourceStatus{{Address: oldAddress, State: "unavailable"}}) {
		t.Fatalf("rollback status = firewall:%v revision:%s sources:%+v", st.Firewall, st.ConfigRevision, st.DirectSources)
	}
	saved, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range []*model.Config{d.Config(), saved} {
		if len(current.Networks) != 1 || current.Networks[0].DirectSourceIPv4 != oldAddress {
			t.Fatalf("failed draft replaced the previous binding: %+v", current.Networks)
		}
	}
}
