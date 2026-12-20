// Package engine manages sing-box inside the keenproxy process.
package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

// ErrRestartDeferred reports that the old instance could not be proven idle
// during a gated restart. The running instance is left untouched.
var ErrRestartDeferred = errors.New("engine restart deferred: live traffic appeared")

// admissionDrainTimeout bounds the wait for already-admitted flows to
// register with the tracker or close. Timeout cannot authorize a swap.
const admissionDrainTimeout = 500 * time.Millisecond

type restartGateKey struct{}

// WithRestartGate attaches a gate that ApplyCtx consults before closing the
// old instance. Returning false aborts the restart with ErrRestartDeferred,
// so a refresh never closes flows that started while the replacement was
// being prepared. With a gate, the old core stops admitting new flows and drains
// in-flight admissions before the final check. An incomplete drain also
// defers the restart.
func WithRestartGate(ctx context.Context, gate func() bool) context.Context {
	return context.WithValue(ctx, restartGateKey{}, gate)
}

func restartGate(ctx context.Context) func() bool {
	gate, _ := ctx.Value(restartGateKey{}).(func() bool)
	return gate
}

type forceRestartKey struct{}

// WithForcedRestart rebinds listeners whose kernel device changed without
// changing the generated configuration. The normal restart gate still applies.
func WithForcedRestart(ctx context.Context) context.Context {
	return context.WithValue(ctx, forceRestartKey{}, true)
}

// PostStartHook runs after a replacement instance starts but before it admits
// traffic, so runtime selections can be seeded ahead of the first connection.
// The engine mutex is held; switchGroup selects without re-locking it.
type PostStartHook func(switchGroup func(group, tag string) bool) error

type postStartHookKey struct{}

// WithPostStartHook attaches a hook invoked before the new instance admits
// traffic. The caller must already hold the daemon lock the hook needs.
func WithPostStartHook(ctx context.Context, hook PostStartHook) context.Context {
	return context.WithValue(ctx, postStartHookKey{}, hook)
}

func postStartHook(ctx context.Context) PostStartHook {
	hook, _ := ctx.Value(postStartHookKey{}).(PostStartHook)
	return hook
}

// Generation identifies one successfully started engine instance. Its zero
// value identifies no instance.
type Generation struct{ state *inboundState }

// Engine owns the embedded sing-box instance and serializes lifecycle operations.
type Engine struct {
	// Tracker receives every routed connection for UI statistics.
	Tracker adapter.ConnectionTracker
	// LogOutput redirects sing-box logs from stderr to a file or /dev/fd/N.
	LogOutput string
	// OnConnectionError receives diagnostics for verified intercepted client flows.
	OnConnectionError func(netip.Addr, string)
	FakeIPRuntime     FakeIPRuntime

	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	box     *box.Box
	current []byte
	inbound *inboundState

	activeGeneration atomic.Pointer[inboundState]
	sourceFence      sourceFence
}

// Apply starts sing-box or restarts it when configuration changes. It reports
// whether a new instance was started.
func (e *Engine) Apply(config []byte) (bool, error) {
	return e.ApplyCtx(context.Background(), config)
}

// ApplyCtx is Apply with a caller context that may carry a restart gate and a
// post-start hook.
func (e *Engine) ApplyCtx(callCtx context.Context, config []byte) (bool, error) {
	return e.ApplyPrepared(callCtx, config, nil)
}

// ApplyPrepared publishes runtime dependencies after any restart gate succeeds
// and before the new core reads its rule sets. prepare also runs on a no-restart
// apply and must not call back into the engine while its mutex is held.
func (e *Engine) ApplyPrepared(callCtx context.Context, config []byte, prepare func() error) (_ bool, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.box != nil && callCtx.Value(forceRestartKey{}) == nil && bytes.Equal(e.current, config) {
		if prepare != nil {
			return false, prepare()
		}
		return false, nil
	}
	var paused bool
	if gate := restartGate(callCtx); e.box != nil && gate != nil {
		if err := e.checkRestartGate(callCtx, gate); err != nil {
			return false, err
		}
		paused = true
		defer func() {
			if paused {
				if resumeErr := e.inbound.resume(); resumeErr != nil {
					err = errors.Join(err, fmt.Errorf("resume interception listeners: %w", resumeErr))
				}
			}
		}()
	}
	if prepare != nil {
		if err := prepare(); err != nil {
			return false, err
		}
	}
	// A hook seeds runtime selections. Hold admission until it runs, even
	// when restoring an instance after a failed replacement left no core.
	hook := postStartHook(callCtx)
	state := newInboundState(e.box != nil || hook != nil)
	state.sourceFence = &e.sourceFence
	ctx, cancel := context.WithCancel(Context(context.Background()))
	ctx = context.WithValue(ctx, inboundStateKey{}, state)
	ctx = context.WithValue(ctx, fakeIPRuntimeKey{}, e.FakeIPRuntime)
	opts, err := decodeOptions(ctx, config)
	if err != nil {
		cancel()
		return false, fmt.Errorf("sing-box configuration: %w", err)
	}
	if e.LogOutput != "" {
		if opts.Log == nil {
			opts.Log = &option.LogOptions{}
		}
		opts.Log.Output = e.LogOutput
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		cancel()
		return false, fmt.Errorf("create sing-box: %w", err)
	}
	state.ctx, state.outbounds = ctx, instance.Outbound()
	if e.OnConnectionError != nil && (opts.Log == nil || !opts.Log.Disabled) {
		state.connectionLogLevel = instance.LogFactory().Level()
		if state.connectionLogLevel >= log.LevelError {
			state.onConnectionError = e.OnConnectionError
		}
	}
	if e.Tracker != nil {
		instance.Router().AppendTracker(&drainTracker{ConnectionTracker: e.Tracker})
	}
	// Dependency preparation and construction can outlive the caller's
	// deadline. A gated attempt must still be authorized at the swap.
	if paused {
		if err := callCtx.Err(); err != nil {
			instance.Close()
			cancel()
			return false, err
		}
	}
	// Close the old instance first because both instances bind the same ports.
	_ = e.closeLocked()
	paused = false
	if err := instance.Start(); err != nil {
		instance.Close()
		cancel()
		return false, fmt.Errorf("start sing-box: %w", err)
	}
	e.ctx, e.cancel, e.box, e.current, e.inbound = ctx, cancel, instance, config, state
	if hook != nil {
		if err := hook(e.selectLocked); err != nil {
			return false, errors.Join(fmt.Errorf("seed outbound selections: %w", err), e.closeLocked())
		}
	}
	if state.held {
		if err := state.activate(); err != nil {
			_ = e.closeLocked()
			return false, fmt.Errorf("start interception listeners: %w", err)
		}
	}
	state.router = instance.Router()
	e.activeGeneration.Store(state)
	return true, nil
}

func (e *Engine) checkRestartGate(ctx context.Context, gate func() bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !gate() {
		return ErrRestartDeferred
	}
	err := e.inbound.pause()
	if err == nil {
		err = e.inbound.barrier.wait(ctx, admissionDrainTimeout)
	} else {
		err = fmt.Errorf("pause interception listeners: %w", err)
	}
	if err == nil {
		idle := gate()
		err = ctx.Err()
		if err == nil && !idle {
			err = ErrRestartDeferred
		}
	}
	if err != nil {
		if resumeErr := e.inbound.resume(); resumeErr != nil {
			return fmt.Errorf("resume interception listeners after %v: %w", err, resumeErr) //nolint:errorlint // intentionally wrap only resumeErr so ErrRestartDeferred is not matched when resume fails
		}
	}
	return err
}

// Close stops the current instance and cancels its engine context.
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closeLocked()
}

// closeLocked releases instance resources while the engine mutex is held.
func (e *Engine) closeLocked() error {
	if e.box == nil {
		return nil
	}
	e.activeGeneration.Store(nil)
	if e.inbound.fakeIP != nil {
		// Retire internal DNS dials before closing the core that owns them.
		e.cancel()
	}
	err := e.box.Close()
	e.cancel()
	e.box, e.current, e.inbound = nil, nil, nil
	return err
}

// Generation snapshots the running instance without acquiring the engine lock.
func (e *Engine) Generation() Generation {
	return Generation{state: e.activeGeneration.Load()}
}

// RuleSetAt reads the published router's immutable tag index without the
// engine mutex. A caller must confirm the generation after checking content.
func (e *Engine) RuleSetAt(generation Generation, tag string) adapter.RuleSet {
	if generation.state == nil || generation.state != e.activeGeneration.Load() {
		return nil
	}
	set, _ := generation.state.router.RuleSet(tag)
	return set
}

// OutboundAt looks up tag only on the captured instance. A later swap cancels
// the returned context; it never replaces the returned outbound.
func (e *Engine) OutboundAt(tag string, generation Generation) (adapter.Outbound, context.Context, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if generation.state == nil || generation.state != e.inbound {
		return nil, nil, false
	}
	return e.outboundLocked(tag)
}

// Outbound returns a running outbound or endpoint by tag, with the engine
// context required to dial through it.
func (e *Engine) Outbound(tag string) (adapter.Outbound, context.Context, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.outboundLocked(tag)
}

func (e *Engine) outboundLocked(tag string) (adapter.Outbound, context.Context, bool) {
	if e.box == nil {
		return nil, nil, false
	}
	o, ok := e.box.Outbound().Outbound(tag)
	return o, e.ctx, ok
}

// Select switches group to outbound tag. Existing selector connections close
// when interrupt_exist_connections is enabled in configuration.
func (e *Engine) Select(group, tag string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.selectLocked(group, tag)
}

// selectLocked switches a selector while the engine mutex is already held.
func (e *Engine) selectLocked(group, tag string) bool {
	o, _, ok := e.outboundLocked(group)
	if !ok {
		return false
	}
	s, ok := o.(interface{ SelectOutbound(string) bool })
	return ok && s.SelectOutbound(tag)
}
