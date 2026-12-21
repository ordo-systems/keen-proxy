package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LoadToken reads the token file or creates it. created reports first creation
// so the caller can announce creation without logging the token.
func LoadToken(path string) (token string, created bool, err error) {
	if raw, err := os.ReadFile(path); err == nil {
		if t := strings.TrimSpace(string(raw)); t != "" {
			return t, false, nil
		}
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", false, err
	}
	token = hex.EncodeToString(b)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", false, err
	}
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return "", false, err
	}
	return token, true, nil
}

// lanOnly accepts private, loopback, and link-local peers based on RemoteAddr.
func (s *Server) lanOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		a, err := netip.ParseAddr(host)
		if err != nil || !(a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()) {
			http.Error(w, "access restricted to local networks", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// tokenOK requires management credentials rather than a trusted-network exemption.
func (s *Server) tokenOK(r *http.Request) bool {
	if got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "); got != "" {
		return subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) == 1
	}
	return s.tokenCookieOK(r)
}

func (s *Server) tokenCookieOK(r *http.Request) bool {
	return s.sessions.valid(r)
}

// trustedNet finds the configured token-exempt network containing the peer.
// It uses only RemoteAddr; client-controlled forwarding headers are untrusted.
// Requests addressed to a public name never qualify: a web page can rebind such
// a name to the router and would otherwise share the panel's origin.
func (s *Server) trustedNet(r *http.Request) (netip.Prefix, bool) {
	if !localHost(r.Host) {
		return netip.Prefix{}, false
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	for _, p := range s.D.NoTokenFrom() {
		if p.Contains(a) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// localSuffixes are special-use domains that public DNS cannot delegate to a
// web page; .lan is the conventional OpenWrt domain.
var localSuffixes = []string{".localhost", ".local", ".lan", ".home.arpa", ".internal"}

// localHost reports whether a Host header can name the router only from inside
// the LAN: an IP literal, localhost, or a name under a local suffix. Other
// names without dots are not trusted: a public DNS apex can have an address.
func localHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if host == "localhost" {
		return true
	}
	for _, suffix := range localSuffixes {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

func (s *Server) panelAuthorized(r *http.Request) bool {
	_, trusted := s.trustedNet(r)
	return trusted || s.tokenOK(r)
}

// auth accepts trusted-network peers or a valid token before calling the endpoint.
func (s *Server) auth(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.panelAuthorized(r) {
			writeError(w, http.StatusUnauthorized, "token login required")
			return
		}
		h(w, r)
	})
}

// login validates the management token and issues a new panel session.
// Failed comparisons incur a fixed delay before the unauthorized response.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !requireSessionOrigin(w, r) || !requireJSON(w, r) {
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSONRequest(w, r, 4<<10, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if token := strings.TrimSpace(req.Token); token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.Token)) != 1 {
		s.auditLogin(r, "error", "invalid token")
		time.Sleep(500 * time.Millisecond) // Slow repeated token guesses.
		writeError(w, http.StatusUnauthorized, "invalid token")
		return
	}
	c := newPanelCookie(r)
	c.Value, c.Expires = s.sessions.start(r)
	c.MaxAge = int(panelSessionTTL / time.Second)
	http.SetCookie(w, c)
	if c.Secure {
		if _, err := r.Cookie(httpPanelCookie); err == nil {
			// Remove the old cookie, which may contain the legacy panel token.
			expirePanelCookie(w, &http.Cookie{Name: httpPanelCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		}
	}
	s.auditLogin(r, "ok", "token login")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// session reports authentication requirements so trusted-network clients
// can enter the UI without a login prompt.
func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, trusted := s.trustedNet(r)
	out := map[string]any{"authed": trusted || s.tokenOK(r), "trusted": trusted, "ip": clientIP(r)}
	if trusted {
		out["network"] = p.String()
		if !s.tokenOK(r) && r.URL.Query().Get("open") == "1" && s.firstTrustedVisit(clientIP(r)) {
			s.auditLogin(r, "ok", "without token — address in network "+p.String())
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// firstTrustedVisit rate-limits trusted-login audit events per address.
func (s *Server) firstTrustedVisit(ip string) bool {
	s.trustedMu.Lock()
	defer s.trustedMu.Unlock()
	if s.trustedSeen == nil {
		s.trustedSeen = map[string]time.Time{}
	}
	if last, ok := s.trustedSeen[ip]; ok && time.Since(last) < time.Hour {
		return false
	}
	s.trustedSeen[ip] = time.Now()
	return true
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !requireSessionOrigin(w, r) {
		return
	}
	s.sessions.revoke(r)
	expirePanelCookie(w, newPanelCookie(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
