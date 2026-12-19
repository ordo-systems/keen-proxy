package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/fakeip"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	sbdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
)

// FakeIPRuntime binds a durable address book and the daemon's real DNS policy
// to the embedded engine. It is fixed before the first Apply.
type FakeIPRuntime struct {
	Path    string
	Resolve func(context.Context, Generation, *dns.Msg) (*dns.Msg, error)
}

// ErrFakeIPStore permits management-only recovery if the address book cannot open.
var ErrFakeIPStore = errors.New("FakeIP address book unavailable")

type fakeIPRuntimeKey struct{}
type fakeIPOptions struct{}

type mappingOptions struct {
	Names []string `json:"names"`
}

type mappingTransport struct {
	sbdns.TransportAdapter
	state       *inboundState
	path        string
	names       []string
	addressBook *fakeip.Store
}

func registerFakeIP(registry *sbdns.TransportRegistry) {
	sbdns.RegisterTransport(registry, fakeip.MappingTransport, func(ctx context.Context, _ log.ContextLogger, tag string, options mappingOptions) (adapter.DNSTransport, error) {
		runtime, _ := ctx.Value(fakeIPRuntimeKey{}).(FakeIPRuntime)
		state, _ := ctx.Value(inboundStateKey{}).(*inboundState)
		return &mappingTransport{TransportAdapter: sbdns.NewTransportAdapter(C.DNSTypeFakeIP, tag, nil), state: state, path: runtime.Path, names: options.Names}, nil
	})
	sbdns.RegisterTransport(registry, fakeip.ResolveTransport, func(ctx context.Context, _ log.ContextLogger, tag string, _ fakeIPOptions) (adapter.DNSTransport, error) {
		runtime, _ := ctx.Value(fakeIPRuntimeKey{}).(FakeIPRuntime)
		state, _ := ctx.Value(inboundStateKey{}).(*inboundState)
		return &realDNSTransport{TransportAdapter: sbdns.NewTransportAdapter(fakeip.ResolveTransport, tag, nil), runtime: runtime, generation: Generation{state: state}}, nil
	})
}

// Start opens the reverse index after the previous instance released it and
// checks capacity without spending any slots on an unaccepted generation.
func (t *mappingTransport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if t.state == nil || t.path == "" {
		return ErrFakeIPStore
	}
	store, err := fakeip.Open(t.path)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrFakeIPStore, err)
	}
	if err := store.CheckCapacity(t.names); err != nil {
		_ = store.Close()
		return fmt.Errorf("%w: %w", ErrFakeIPStore, err)
	}
	t.addressBook = store
	t.state.fakeIP = store
	t.state.fakeIPNames = t.names
	scope.Add(store.Close)
	return nil
}

func (t *mappingTransport) Store() adapter.FakeIPStore { return fakeIPStore{t.addressBook} }
func (t *mappingTransport) Reset()                     {}
func (t *mappingTransport) Exchange(context.Context, *dns.Msg) (*dns.Msg, error) {
	return nil, errors.New("FakeIP mapping transport does not resolve DNS")
}
func (t *mappingTransport) ExchangeAsync(ctx context.Context, msg *dns.Msg, callback func(*dns.Msg, error)) {
	callback(t.Exchange(ctx, msg))
}

// The engine uses this view for reverse routing only. Reset must not erase a
// mapping which LAN clients can still have cached.
type fakeIPStore struct{ *fakeip.Store }

func (s fakeIPStore) Start() error { return nil }
func (s fakeIPStore) Create(string, bool) (netip.Addr, error) {
	return netip.Addr{}, errors.New("FakeIP mappings can only be provisioned by configuration")
}
func (s fakeIPStore) Reset() error {
	return errors.New("FakeIP mappings cannot be reset while in service")
}

type realDNSTransport struct {
	sbdns.TransportAdapter
	runtime    FakeIPRuntime
	generation Generation
}

func (t *realDNSTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (t *realDNSTransport) Reset()                                         {}
func (t *realDNSTransport) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	if t.runtime.Resolve == nil {
		return nil, errors.New("FakeIP real resolver is unavailable")
	}
	return t.runtime.Resolve(ctx, t.generation, msg)
}
func (t *realDNSTransport) ExchangeAsync(ctx context.Context, msg *dns.Msg, callback func(*dns.Msg, error)) {
	callback(t.Exchange(ctx, msg))
}

// CheckExistingFakeIPCapacity rejects an oversized draft without disrupting the
// active core. If no address book is open, transport start performs the check.
func (e *Engine) CheckExistingFakeIPCapacity(names []string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(names) == 0 || e.inbound == nil || e.inbound.fakeIP == nil {
		return nil
	}
	if err := e.inbound.fakeIP.CheckCapacity(names); err != nil {
		return fmt.Errorf("%w: %w", ErrFakeIPStore, err)
	}
	return nil
}

// ProvisionFakeIP commits the active engine's checked names only when the
// daemon has installed interception. The immutable lookup must be used with
// this generation; historical names remain available for reverse recovery.
func (e *Engine) ProvisionFakeIP(g Generation) (func(string) (netip.Addr, bool), error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if g.state == nil || g.state != e.inbound || g.state.fakeIP == nil {
		return nil, ErrFakeIPStore
	}
	if g.state.fakeNames == nil {
		names, err := g.state.fakeIP.Provision(g.state.fakeIPNames)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrFakeIPStore, err)
		}
		g.state.fakeNames = names
	}
	names := g.state.fakeNames
	return func(name string) (netip.Addr, bool) {
		if e.activeGeneration.Load() != g.state {
			return netip.Addr{}, false
		}
		addr, ok := names[name]
		return addr, ok
	}, nil
}

// DNSOutbound reads the captured instance without the engine lock: a DNS
// exchange may be running inside a route that the engine is closing.
func (g Generation) DNSOutbound(tag string) (adapter.Outbound, context.Context, bool) {
	if g.state == nil || g.state.outbounds == nil || g.state.ctx.Err() != nil {
		return nil, nil, false
	}
	outbound, ok := g.state.outbounds.Outbound(tag)
	return outbound, g.state.ctx, ok
}
