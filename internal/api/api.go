// Package api serves the keenProxy HTTP API and web interface.
//
// Authentication accepts Authorization: Bearer or a server-side panel session.
// The management token is loaded from api.token_file or created on first startup.
// A separate address guard restricts access to private, loopback, and link-local
// peers even when the listening port is exposed.
package api

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
	"github.com/ordo-systems/keen-proxy/internal/domain/stats"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
)

// Server binds daemon operations, authentication policy, and embedded UI assets.
type Server struct {
	D       Daemon
	Token   string
	UI      fs.FS
	Log     *slog.Logger
	Updates *update.Manager

	sessions       panelSessions
	supportBusy    atomic.Bool
	resourceBusy   atomic.Bool
	journalStreams atomic.Int32

	// Track the last audited trusted login per address so opening another page
	// does not produce a separate login event.
	trustedMu   sync.Mutex
	trustedSeen map[string]time.Time
}

// Handler builds the API routes and applies the peer-address guard to all requests.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /api/diagnostics/check", s.auth(s.diagnosticCheck))
	mux.Handle("GET /api/diagnostics/bundle", s.auth(s.supportBundle))
	mux.Handle("GET /api/diagnostics/kernel-modules", s.auth(s.kernelModules))
	mux.HandleFunc("POST /api/diagnostics/kernel-modules/{feature}/load", s.mutateKernelModule)
	mux.HandleFunc("PUT /api/diagnostics/kernel-modules/{feature}/autoload", s.mutateKernelModule)
	mux.Handle("GET /api/diagnostics/entware-packages", s.auth(s.entwarePackages))
	mux.HandleFunc("POST /api/diagnostics/entware-packages/install", s.installEntwarePackages)
	mux.Handle("GET /api/diagnostics/tproxy", s.auth(s.tproxyReadiness))
	mux.Handle("POST /api/diagnostics/tproxy/retry", s.auth(s.retryTProxy))
	mux.Handle("GET /api/catalog", s.auth(s.catalog))
	mux.Handle("GET /api/features", s.auth(s.features))
	mux.Handle("POST /api/presets/preview", s.auth(s.presetPreview))
	mux.Handle("POST /api/resources/preview", s.resourceExchange("application/octet-stream", resourceexchange.MaxFileBytes, previewResources))
	mux.Handle("POST /api/resources/export", s.resourceExchange("application/json", maxResourceExportBytes, exportResources))
	mux.Handle("GET /api/native-rule-sets", s.auth(s.nativeSRSStatuses))
	mux.HandleFunc("POST /api/native-rule-sets/stage", s.nativeSRSManagement(s.stageNativeSRS))
	mux.HandleFunc("POST /api/native-rule-sets/geosite", s.nativeSRSManagement(s.geoSite))
	mux.HandleFunc("POST /api/native-rule-sets/{id}/refresh", s.nativeSRSManagement(refreshNativeSRS))
	mux.HandleFunc("GET /api/native-rule-sets/blob/{digest}", s.nativeSRSManagement(downloadNativeSRS))
	mux.Handle("POST /api/filters/refresh", s.auth(s.refreshFilters))
	mux.Handle("POST /api/dns/check", s.auth(s.checkDNS))
	mux.Handle("GET /api/geoip", s.auth(s.geoDatabases))
	mux.Handle("POST /api/geoip/update", s.auth(s.updateGeo))
	mux.Handle("POST /api/geoip/lookup", s.auth(s.lookupGeo))
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("GET /api/session", s.session)
	mux.Handle("GET /api/domains", s.auth(s.domainStatus))
	mux.Handle("POST /api/domains/resolve", s.auth(s.resolveDomains))
	mux.Handle("GET /api/status", s.auth(s.status))
	mux.Handle("GET /api/firewall/status", s.auth(s.firewallStatus))
	mux.Handle("GET /api/config", s.auth(s.getConfig))
	mux.Handle("GET /api/config/yaml", s.auth(s.yamlExport))
	mux.Handle("POST /api/config/import", s.auth(s.yamlImport))
	mux.Handle("GET /api/config/previous", s.auth(s.previousConfig))
	mux.Handle("PUT /api/config", s.auth(s.putConfig))
	mux.Handle("POST /api/config/validate", s.auth(s.validateConfig))
	mux.Handle("GET /api/devices", s.auth(s.devices))
	mux.Handle("GET /api/ndms-policy", s.auth(s.ndmsPolicy))
	mux.Handle("GET /api/ndms-dns", s.auth(s.ndmsDNS))
	mux.Handle("GET /api/interfaces", s.auth(s.interfaces))
	mux.Handle("GET /api/direct-sources", s.auth(s.directSources))
	mux.Handle("POST /api/links/parse", s.auth(s.parseLink))
	mux.Handle("POST /api/subscriptions/preview", s.auth(s.subscriptionPreview))
	mux.Handle("POST /api/subscriptions/refresh", s.auth(s.subscriptionRefresh))
	mux.Handle("POST /api/subscriptions/apply", s.auth(s.subscriptionApply))
	mux.Handle("POST /api/amnezia/import", s.auth(s.amneziaImport))
	mux.Handle("GET /api/stats", s.auth(s.stats))
	mux.Handle("GET /api/stats/hosts", s.auth(s.hosts))
	mux.Handle("GET /api/journal/{kind}", s.auth(s.journalPage))
	mux.Handle("GET /api/journal/{kind}/stream", s.auth(s.journalStream))
	mux.Handle("GET /api/journal/{kind}/export", s.auth(s.journalExport))
	s.updateRoutes(mux)
	mux.Handle("/api/", http.NotFoundHandler())
	mux.Handle("/", s.ui())
	return s.lanOnly(mux)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	build := runningBuild
	if u, ok := s.demoUpdaterPort(); ok {
		build.Version, build.Variant, build.Arch, build.Revision, build.Dirty = u.DemoBuildIdentity(releaseVersion)
	}
	writeJSON(w, http.StatusOK, struct {
		daemon.Status
		Build buildIdentity `json:"build"`
	}{s.D.Status(r.Context()), build})
}

func (s *Server) firewallStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, s.D.FirewallStatus(r.Context()))
}

func (s *Server) devices(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	list := s.D.Devices()
	if list == nil {
		list = []daemon.Device{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) directSources(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rows, err := s.D.DirectSources()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, daemon.ErrDirectSourceInventory.Error())
		return
	}
	if rows == nil {
		rows = []daemon.DirectSourceAddress{}
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) ndmsPolicy(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, s.D.NDMSPolicy())
}

func (s *Server) ndmsDNS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, s.D.NDMSLocalDNS(r.Context()))
}

// stats returns per-connection summaries, including history when series=1.
func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.D.Stats(r.URL.Query().Get("series") == "1"))
}

// hosts returns the busiest hosts matching q and the match count before limit.
// A missing or out-of-range limit keeps the historical default of 200; the
// upper bound is the tracker's retention, so callers can request every host.
func (s *Server) hosts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > stats.MaxHosts {
		limit = 200
	}
	list, total := s.D.Hosts(q.Get("tag"), q.Get("q"), limit)
	// Keep the JSON list contract independent of nil backend slices.
	if list == nil {
		list = []stats.Host{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": list, "total": total})
}

// requireBrowserJSON rejects cross-origin browser requests and non-JSON bodies
// before handlers that can act on behalf of a token-exempt peer.
func requireBrowserJSON(w http.ResponseWriter, r *http.Request) bool {
	if err := browserOrigin.Check(r); err != nil {
		writeError(w, http.StatusForbidden, "cross-origin request denied")
		return false
	}
	return requireJSON(w, r)
}

func requireJSON(w http.ResponseWriter, r *http.Request) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "expected Content-Type: application/json")
		return false
	}
	return true
}

// ui serves embedded assets and falls back to index.html for client-side routes
// such as /connections. Unknown API paths remain 404 responses.
func (s *Server) ui() http.Handler {
	files := http.FileServerFS(s.UI)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p != "" {
			if _, err := fs.Stat(s.UI, p); errors.Is(err, fs.ErrNotExist) {
				r = r.Clone(r.Context())
				r.URL.Path = "/"
			}
		}
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		files.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
