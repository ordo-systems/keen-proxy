package api

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// Bound input before YAML allocates its document tree. Raw transport still
// leaves room for a large local preset copied into a routing group.
const maxYAMLImportBytes = 3 << 20

// decodeFeatureRequest accepts one JSON value up to 2 MiB and rejects unknown fields.
func decodeFeatureRequest(w http.ResponseWriter, r *http.Request, v any) error {
	return decodeJSONRequest(w, r, 2<<20, v)
}

func decodeJSONRequest(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		var limitError *http.MaxBytesError
		if errors.As(err, &limitError) {
			return err
		}
		return io.ErrUnexpectedEOF
	}
	return nil
}

// yamlExport serves a restorable backup or an explicitly non-restorable redacted support file.
func (s *Server) yamlExport(w http.ResponseWriter, r *http.Request) {
	c := s.D.Config()
	if c == nil {
		writeError(w, http.StatusServiceUnavailable, daemon.ErrConfigStarting.Error())
		return
	}
	backup := *c
	if len(backup.LAN.ConfirmedLANs) != 0 {
		// Confirmations apply only to the router where they were granted.
		backup.LAN.ConfirmedLANs = nil
		backup.LAN.StrictIngress = true
	}
	name := "keenproxy-backup.yaml"
	redacted := r.URL.Query().Get("redacted") == "1"
	if redacted {
		c = redactedYAMLConfig(&backup)
		name = "keenproxy-support-redacted.yaml"
	} else {
		// Change only the backup's wire version, not the live snapshot.
		backup.SchemaVersion = portableSchemaVersion
		c = &backup
	}
	raw, err := c.Marshal()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if redacted {
		raw = append([]byte("# SUPPORT ONLY — secrets removed; not a restorable backup\nredacted: true\n"), raw...)
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Write(raw)
}

// redactedYAMLConfig strips sensitive fields without changing the applied snapshot.
func redactedYAMLConfig(backup *model.Config) *model.Config {
	cp := backup.Clone()
	redactYAMLTopology(cp)
	cp.API.TLSCertFile, cp.API.TLSKeyFile = "", ""
	cp.LocalPresets = nil
	cp.GeoSiteURL = ""
	cp.NativeRuleSets = nil
	for i := range cp.Clients {
		cp.Clients[i].DirectSourceIPv4, cp.Clients[i].DirectSourceIPv6 = "", ""
	}
	cp.DNS.Upstreams = []string{"REDACTED"}
	cp.DNS.ClientIPUpstream = ""
	cp.DNS.UDPFallback = ""
	cp.DNS.BypassSources = nil
	cp.OpenWrtScope = nil
	cp.InterceptionBypass = nil
	for i := range cp.GeoIP.Databases {
		if cp.GeoIP.Databases[i].URL != "" {
			cp.GeoIP.Databases[i].URL = "REDACTED"
		}
	}
	cp.Failover.URL = "REDACTED"
	for i := range cp.Filters.Sources {
		cp.Filters.Sources[i].URL = "REDACTED"
	}
	for i := range cp.Subscriptions {
		cp.Subscriptions[i].URL = "REDACTED"
		// A custom User-Agent can embed account or client identifiers.
		cp.Subscriptions[i].UserAgent = ""
	}
	// Clear entire profiles, including AmneziaWG text, rather than guessing secret fields.
	for i := range cp.Connections {
		cn := &cp.Connections[i]
		cn.Link = "REDACTED"
		cn.WireGuard = nil
		cn.Outbound = nil
		cn.Endpoint = nil
		cn.TrustTunnel = nil
		cn.AmneziaWG = ""
	}
	return cp
}

// redactYAMLTopology aliases names and references in a private copy. Numbering
// is shared across kinds and assigned in first-use order within this export.
func redactYAMLTopology(cp *model.Config) {
	aliases := make(map[string]string)
	alias := func(kind, name string) string {
		if name == "" {
			return ""
		}
		key := kind + "\x00" + name
		if value, exists := aliases[key]; exists {
			return value
		}
		value := kind + ":" + strconv.Itoa(len(aliases)+1)
		aliases[key] = value
		return value
	}
	cp.NDMSPolicy = alias("ndms-policy", cp.NDMSPolicy)
	for i := range cp.NDMSProfiles {
		cp.NDMSProfiles[i].ID = alias("ndms-policy", cp.NDMSProfiles[i].ID)
	}
	cp.LAN.Interface = alias("interface", cp.LAN.Interface)
	cp.LAN.WAN = alias("interface", cp.LAN.WAN)
	for i, name := range cp.LAN.AdditionalInterfaces {
		cp.LAN.AdditionalInterfaces[i] = alias("interface", name)
	}
	for i, name := range cp.LAN.AdditionalWANs {
		cp.LAN.AdditionalWANs[i] = alias("interface", name)
	}
	// Clients.vue can store a detected kernel name as a network label.
	// Alias every network name without guessing where the label came from.
	for i := range cp.Networks {
		cp.Networks[i].Name = alias("network", cp.Networks[i].Name)
		cp.Networks[i].DirectSourceIPv4, cp.Networks[i].DirectSourceIPv6 = "", ""
	}
	for i := range cp.Groups {
		cp.Groups[i].DisabledEntries = nil
		cp.Groups[i].NativeRuleSets = nil
		for j, id := range cp.Groups[i].NDMSProfiles {
			cp.Groups[i].NDMSProfiles[j] = alias("ndms-policy", id)
		}
	}
}

// previousConfig returns the optional prior configuration as an uncached draft candidate.
// It never restores or applies the returned configuration.
func (s *Server) previousConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	d, ok := s.D.(interface{ PreviousConfig() (*model.Config, error) })
	if !ok {
		writeError(w, http.StatusNotFound, "Previous file is unavailable in demo")
		return
	}
	c, err := d.PreviousConfig()
	if errors.Is(err, configstore.ErrNoPrevious) {
		writeError(w, http.StatusNotFound, "No previous configuration")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Previous configuration could not be read: "+configstore.DiagnosticReason(err))
		return
	}
	if c != nil && len(c.LAN.ConfirmedLANs) != 0 {
		// The stored snapshot remains intact for recovery. A restore draft
		// must not resurrect confirmations that are no longer active.
		draft := *c
		var grants map[string]string
		if current := s.D.Config(); current != nil {
			grants = current.LAN.ConfirmedLANs
			// A later change must make this draft stale, not regrant a confirmation.
			draft.Revision = current.Revision
		}
		draft.LAN.ConfirmedLANs = make(map[string]string)
		for name, digest := range c.LAN.ConfirmedLANs {
			if active, ok := grants[name]; ok && active == digest {
				draft.LAN.ConfirmedLANs[name] = digest
			} else {
				draft.LAN.StrictIngress = true
			}
		}
		c = &draft
	}
	writeJSON(w, http.StatusOK, c)
}

// yamlImport parses and validates YAML for preview without applying it.
func (s *Server) yamlImport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.resourceBusy.CompareAndSwap(false, true) {
		rejectResourceRequest(w, r, http.StatusServiceUnavailable, "another file conversion is in progress")
		return
	}
	defer s.resourceBusy.Store(false)
	setFileConversionDeadlines(w)

	var raw []byte
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentType == "application/yaml" {
		const tooLarge = "YAML configuration exceeds 3 MiB"
		if r.ContentLength > maxYAMLImportBytes {
			rejectResourceRequest(w, r, http.StatusRequestEntityTooLarge, tooLarge)
			return
		}
		var err error
		raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxYAMLImportBytes))
		if err != nil {
			var limit *http.MaxBytesError
			if errors.As(err, &limit) {
				writeError(w, http.StatusRequestEntityTooLarge, tooLarge)
			} else {
				writeError(w, http.StatusBadRequest, err.Error())
			}
			return
		}
	} else {
		// Preserve the small JSON wrapper for existing clients. The panel sends
		// YAML directly so JSON escape expansion does not consume its budget.
		var req struct {
			YAML string `json:"yaml"`
		}
		if err := decodeFeatureRequest(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		raw = []byte(req.YAML)
	}
	c, err := parseYAMLBackup(raw)
	if err == nil {
		err = s.validateDNSRouterVPN(c)
	}
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, c)
}
