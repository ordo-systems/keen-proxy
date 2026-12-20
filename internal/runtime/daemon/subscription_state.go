package daemon

import (
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

func newSubscriptionRuntime() subscriptionRuntime {
	return subscriptionRuntime{
		subs:    map[string]*subState{},
		subWake: make(chan struct{}, 1),
	}
}

// chainsLocked returns the currently published subscription chains.
// Caller must hold Daemon.mu.
func (s *subscriptionRuntime) chainsLocked() []compile.SubscriptionChain {
	return s.subChains
}

// setChainsLocked replaces the published subscription chains.
// Caller must hold Daemon.mu.
func (s *subscriptionRuntime) setChainsLocked(chains []compile.SubscriptionChain) {
	s.subChains = chains
}

// stateLocked returns the tracked feed state for id, or nil if unseen.
// Caller must hold Daemon.mu.
func (s *subscriptionRuntime) stateLocked(id string) *subState {
	return s.subs[id]
}

// ensureStateLocked returns the tracked feed state for id, allocating an entry
// when none exists yet.
// Caller must hold Daemon.mu.
func (s *subscriptionRuntime) ensureStateLocked(id string) *subState {
	if s.subs == nil {
		s.subs = map[string]*subState{}
	}
	st := s.subs[id]
	if st == nil {
		st = &subState{}
		s.subs[id] = st
	}
	return st
}

// syncSourcesLocked cancels in-flight refreshes and drops per-feed state for
// subscriptions whose source, enabled flag, HWID opt-in, or User-Agent changed
// between prev and next.
// Caller must hold Daemon.mu.
func (s *subscriptionRuntime) syncSourcesLocked(prev, next *model.Config) {
	if prev == nil {
		return
	}
	for id, st := range s.subs {
		old, cur := prev.SubscriptionByID(id), next.SubscriptionByID(id)
		if old == nil || cur == nil || old.URL != cur.URL || old.Disabled != cur.Disabled || old.SendHWID != cur.SendHWID || old.UserAgent != cur.UserAgent {
			if st.cancelFetch != nil {
				st.cancelFetch()
			}
			delete(s.subs, id)
		}
	}
}

// wake signals the background subscription loop without blocking.
// Safe to call without Daemon.mu (subWake is immutable after New).
func (s *subscriptionRuntime) wake() {
	select {
	case s.subWake <- struct{}{}:
	default:
	}
}

// wakeCh returns the wake notification channel consumed by runSubscriptions.
// Safe to call without Daemon.mu (subWake is immutable after New).
func (s *subscriptionRuntime) wakeCh() <-chan struct{} {
	return s.subWake
}

// getOrLoadInstallationSecret returns the cached installation HWID secret or
// initializes it via load under installationSecretMu.
// Uses installationSecretMu independently of Daemon.mu.
func (s *subscriptionRuntime) getOrLoadInstallationSecret(load func() (string, error)) (string, error) {
	s.installationSecretMu.Lock()
	defer s.installationSecretMu.Unlock()
	if s.installationSecret != "" {
		return s.installationSecret, nil
	}
	secret, err := load()
	if err != nil {
		return "", err
	}
	s.installationSecret = secret
	return s.installationSecret, nil
}
