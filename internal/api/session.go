package api

import (
	"crypto/rand"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	cookieName        = "keenproxy_token" // Keep the scope so sign-in replaces the legacy cookie.
	panelSessionTTL   = 30 * 24 * time.Hour
	panelSessionLimit = 32
)

// A session issued on one transport cannot be used on the other, even when
// both listeners share a Server and the browser sends the cookie to both.
type panelSessionID struct {
	value string
	tls   bool
}

func requestSessionID(r *http.Request) panelSessionID {
	if c, err := r.Cookie(cookieName); err == nil {
		return panelSessionID{value: c.Value, tls: r.TLS != nil}
	}
	return panelSessionID{}
}

// panelSessions is a bounded process-local store with a fixed session lifetime.
// Entries expire independently of the cookie's client-side lifetime.
type panelSessions struct {
	mu      sync.Mutex
	expires map[panelSessionID]time.Time
}

func (s *panelSessions) start(r *http.Request) (string, time.Time) {
	previous := requestSessionID(r)
	id := panelSessionID{value: rand.Text(), tls: r.TLS != nil}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.expires == nil {
		s.expires = make(map[panelSessionID]time.Time)
	}
	delete(s.expires, previous)
	if len(s.expires) == panelSessionLimit {
		// Earliest expiry is the oldest session, expired or not.
		var oldest panelSessionID
		var earliest time.Time
		for id, expiry := range s.expires {
			if earliest.IsZero() || expiry.Before(earliest) {
				oldest, earliest = id, expiry
			}
		}
		delete(s.expires, oldest)
	}
	expiry := time.Now().Add(panelSessionTTL)
	s.expires[id] = expiry
	return id.value, expiry
}

func (s *panelSessions) valid(r *http.Request) bool {
	id := requestSessionID(r)
	if id.value == "" {
		return false
	}
	s.mu.Lock()
	expiry, ok := s.expires[id]
	s.mu.Unlock()
	return ok && time.Now().Before(expiry)
}

func (s *panelSessions) revoke(r *http.Request) {
	id := requestSessionID(r)
	if id.value == "" {
		return
	}
	s.mu.Lock()
	delete(s.expires, id)
	s.mu.Unlock()
}

func newPanelCookie(r *http.Request) *http.Cookie {
	return &http.Cookie{
		Name: cookieName, Path: "/", HttpOnly: true,
		Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode,
	}
}

// CrossOriginProtection checks Fetch Metadata, but its Origin fallback
// compares only the host. Session endpoints also distinguish HTTP from HTTPS.
func requireSessionOrigin(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	scheme := "http://"
	if r.TLS != nil {
		scheme = "https://"
	}
	if (origin == "" || strings.EqualFold(origin, scheme+r.Host)) && browserOrigin.Check(r) == nil {
		return true
	}
	writeError(w, http.StatusForbidden, "cross-origin request denied")
	return false
}
