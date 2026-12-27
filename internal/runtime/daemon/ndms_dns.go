package daemon

import (
	"context"
	"net/netip"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/ndms"
)

// NDMSDNSStatus exposes router-imported static DNS records and poll state
// without leaking raw RCI error text.
type NDMSDNSStatus struct {
	State   string            `json:"state"`
	Records []model.DNSRecord `json:"records"`
	Reason  string            `json:"reason,omitempty"`
}

// ndmsDNSState tracks the last polled raw NDMS static host table, the
// effective filtered record set derived from it, the config pointer used to
// build the currently published LocalDNS index, and a monotonic generation
// incremented on every poll observation or Apply NDMSRecords transition.
type ndmsDNSState struct {
	raw        []ndms.DNSHost
	loaded     bool
	reason     string
	active     []model.DNSRecord
	builtCfg   *model.Config
	generation uint64
}

type ndmsDNSPoll struct {
	polled     bool
	generation uint64
	hosts      []ndms.DNSHost
	reason     string
}

type ndmsDNSPreviewCall struct {
	done    chan struct{}
	hosts   []ndms.DNSHost
	reason  string
	waiters int // test hook: number of callers awaiting this in-flight preview
}

func (s *ndmsDNSState) observe(hosts []ndms.DNSHost, reason string) {
	s.generation++
	s.reason = reason
	if reason == "" {
		s.raw = hosts
		s.loaded = true
	}
}

func (s *ndmsDNSState) clear() {
	s.generation++
	s.raw = nil
	s.loaded = false
	s.reason = ""
}

func ndmsHostsToRecords(hosts []ndms.DNSHost) []model.DNSRecord {
	if len(hosts) == 0 {
		return nil
	}
	records := make([]model.DNSRecord, len(hosts))
	for i, h := range hosts {
		records[i] = model.DNSRecord{Name: h.Domain, IP: h.Address}
	}
	return records
}

func ndmsDNSStatusState(reason string, loaded bool) string {
	switch {
	case reason == "" && loaded:
		return "ready"
	case reason == ndmsPlatform && !loaded:
		return "unsupported"
	case loaded:
		return "stale"
	default:
		return "unavailable"
	}
}

func (d *Daemon) pollNDMSDNS(ctx context.Context) ([]ndms.DNSHost, string) {
	if d.readNDMSDNS == nil {
		return nil, ndmsPlatform
	}
	return d.readNDMSDNS(ctx)
}

// rebuildLocalDNSLocked recomputes the effective imported records and publishes
// the combined LocalDNS index atomically when the config pointer or effective
// imported set changed. It reports whether the effective imported record set
// changed.
func (d *Daemon) rebuildLocalDNSLocked() bool {
	var imported []model.DNSRecord
	var manual []model.DNSRecord
	if d.cfg != nil {
		manual = d.cfg.DNS.Records
		if d.cfg.DNS.NDMSRecords && d.ndmsDNS.loaded {
			imported = model.FilterImportedDNSRecords(ndmsHostsToRecords(d.ndmsDNS.raw), d.cfg.FakeIPActive())
		}
	}
	changed := !slices.Equal(d.ndmsDNS.active, imported)
	if !changed && d.ndmsDNS.builtCfg == d.cfg && d.localDNS.Load() != nil {
		return false
	}
	d.ndmsDNS.active = imported
	d.ndmsDNS.builtCfg = d.cfg
	combined := model.NewLocalDNS(imported, manual)
	d.localDNS.Store(&combined)
	return changed
}

// activeLocalDNS returns the active combined local DNS index without locking.
func (d *Daemon) activeLocalDNS() model.LocalDNS {
	if l := d.localDNS.Load(); l != nil {
		return *l
	}
	if cfg := d.live.Load(); cfg != nil {
		return cfg.DNS.LocalDNS()
	}
	return model.LocalDNS{}
}

// lookupLocalDNS serves lock-free local DNS lookups on the DNS listener hot path.
func (d *Daemon) lookupLocalDNS(name string) (netip.Addr, bool) {
	return d.activeLocalDNS().Lookup(name)
}

// NDMSLocalDNS returns the cached NDMS static DNS state when import is enabled,
// or performs a read-only coalesced on-demand preview when disabled without
// mutating the active local DNS index.
func (d *Daemon) NDMSLocalDNS(ctx context.Context) NDMSDNSStatus {
	d.mu.Lock()
	enabled := d.cfg != nil && d.cfg.DNS.NDMSRecords
	fakeIP := d.cfg != nil && d.cfg.FakeIPActive()
	if enabled {
		records := slices.Clone(d.ndmsDNS.active)
		if records == nil {
			records = []model.DNSRecord{}
		}
		reason := d.ndmsDNS.reason
		state := ndmsDNSStatusState(reason, d.ndmsDNS.loaded)
		d.mu.Unlock()
		return NDMSDNSStatus{
			State:   state,
			Records: records,
			Reason:  reason,
		}
	}
	if ctx.Err() != nil {
		d.mu.Unlock()
		return NDMSDNSStatus{
			State:   "unavailable",
			Records: []model.DNSRecord{},
			Reason:  ndms.ReasonRead,
		}
	}
	call := d.ndmsDNSPreview
	if call == nil {
		call = &ndmsDNSPreviewCall{done: make(chan struct{})}
		d.ndmsDNSPreview = call
		pollCtx := d.runCtx
		if pollCtx == nil {
			pollCtx = context.Background()
		}
		go func() {
			hosts, reason := d.pollNDMSDNS(pollCtx)
			call.hosts, call.reason = hosts, reason
			d.mu.Lock()
			if d.ndmsDNSPreview == call {
				d.ndmsDNSPreview = nil
			}
			d.mu.Unlock()
			close(call.done)
		}()
	}
	call.waiters++
	d.mu.Unlock()

	select {
	case <-call.done:
	case <-ctx.Done():
		return NDMSDNSStatus{
			State:   "unavailable",
			Records: []model.DNSRecord{},
			Reason:  ndms.ReasonRead,
		}
	}

	if call.reason != "" {
		return NDMSDNSStatus{
			State:   ndmsDNSStatusState(call.reason, false),
			Records: []model.DNSRecord{},
			Reason:  call.reason,
		}
	}
	return NDMSDNSStatus{
		State:   "ready",
		Records: model.FilterImportedDNSRecords(ndmsHostsToRecords(call.hosts), fakeIP),
	}
}
