package wanroles

import (
	"context"
	"net"
	"net/netip"
	"sync"
)

// The daemon runs in one network namespace per process. A clean process
// restart has no past firmware exclusions; kernel guards remain independent.
var daemonRoles runtimeReader

type runtimeReader struct {
	mu        sync.Mutex
	protected map[string]string
}

func (r *runtimeReader) fromInventory(ctx context.Context, links []net.Interface, raw []byte, ready func() bool,
	query func(context.Context, string) []byte, addresses func(context.Context) map[int][]netip.Addr) View {
	if len(links) == 0 || ctx.Err() != nil {
		return View{}
	}
	ctx, cancel := context.WithTimeout(ctx, readBudget)
	defer cancel()
	if !ready() {
		query = nil
	}
	return r.retain(inventoryView(ctx, links, raw, query, addresses))
}

func (r *runtimeReader) read(ctx context.Context, links []net.Interface, ready func() bool, query func(context.Context, string) []byte,
	addresses func(context.Context) map[int][]netip.Addr) View {
	var fresh View
	if len(links) != 0 && ctx.Err() == nil && ready() {
		ctx, cancel := context.WithTimeout(ctx, readBudget)
		defer cancel()
		fresh = inventoryView(ctx, links, query(ctx, showInterfaces), query, addresses)
	}
	return r.retain(fresh)
}

// retain merges completed snapshots after CLI and kernel reads have finished.
func (r *runtimeReader) retain(fresh View) View {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Fresh protection keys are drawn only from the caller's kernel links,
	// not free-form CLI identifiers. Keep one static reason per IFNAMSIZ-1
	// name for the process lifetime; only local netdevice churn grows this set.
	for name, reason := range fresh.Protected {
		if name == "" || len(name) > 15 || r.protected[name] != "" {
			continue
		}
		if r.protected == nil {
			r.protected = make(map[string]string)
		}
		r.protected[name] = reason
	}
	// View maps are caller-owned; neither labels nor snapshot maps are cached.
	if fresh.Protected == nil && len(r.protected) != 0 {
		fresh.Protected = make(map[string]string, len(r.protected))
	}
	for name, reason := range r.protected {
		if _, exists := fresh.Protected[name]; !exists {
			fresh.Protected[name] = "retained Keenetic protection (not freshly confirmed): " + reason
		}
	}
	return fresh
}
