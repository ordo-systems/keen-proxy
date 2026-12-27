package ndms

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DefaultURL is the local read-only NDMS RCI HTTP endpoint.
	DefaultURL         = "http://127.0.0.1:79"
	CatalogPath        = "/rci/show/ip/policy"
	HotspotPath        = "/rci/show/rc/ip/hotspot"
	RuntimeHotspotPath = "/rci/show/ip/hotspot"
	DNSHostsPath       = "/rci/show/rc/ip/host"
	MaxDNSHosts        = 4096
	BodyLimit          = 1 << 20
	Timeout            = 2 * time.Second // budget for both snapshot requests together

	// Stable failure reason codes returned without leaking raw RCI error details.
	ReasonPlatform      = "platform"
	ReasonAPI           = "api"
	ReasonAccess        = "access"
	ReasonFormat        = "format"
	ReasonRead          = "read"
	ReasonPolicyMissing = "policy_missing"
)

// Policy identifies one router-owned policy by its opaque ID.
type Policy struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// DNSHost is a raw static "ip host" entry returned by Keenetic NDMS RCI.
type DNSHost struct {
	Domain  string `json:"domain"`
	Address string `json:"address"`
}

// Snapshot is a validated policy catalog and configured host table from one poll.
// A present MAC mapped to the empty string is a known host on the default policy.
type Snapshot struct {
	Policies []Policy
	Hosts    map[string]string
}

// NewHTTPClient returns an HTTP client configured for local read-only RCI polls
// without environment proxies, redirects, or response compression.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DisableCompression:     true,
			MaxResponseHeaderBytes: 32 << 10,
			MaxIdleConnsPerHost:    1,
			IdleConnTimeout:        10 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ReadSnapshot fetches and validates both the policy catalog and configured host
// table within a single shared Timeout budget.
func ReadSnapshot(ctx context.Context, client *http.Client, baseURL string) (Snapshot, string) {
	if client == nil {
		client = NewHTTPClient()
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	catalog, reason := ReadObject(ctx, client, baseURL+CatalogPath)
	if reason != "" {
		return Snapshot{}, reason
	}
	policies := ParsePolicies(catalog)
	if policies == nil {
		return Snapshot{}, ReasonFormat
	}
	hotspot, reason := ReadObject(ctx, client, baseURL+HotspotPath)
	if reason != "" {
		return Snapshot{}, reason
	}
	hosts := ParseHosts(hotspot["host"], catalog)
	if hosts == nil {
		return Snapshot{}, ReasonFormat
	}
	return Snapshot{Policies: policies, Hosts: hosts}, ""
}

// ParsePolicies validates an RCI policy catalog object and returns policies
// sorted by ID. Nil means an invalid catalog; a non-nil empty slice is valid.
func ParsePolicies(catalog map[string]json.RawMessage) []Policy {
	policies := make([]Policy, 0, len(catalog))
	for id, raw := range catalog {
		row, ok := DecodeObject(raw)
		if !ok || strings.TrimSpace(id) == "" {
			return nil
		}
		name := id
		if description, present := row["description"]; present {
			value, ok := DecodeString(description)
			if !ok {
				return nil
			}
			if strings.TrimSpace(value) != "" {
				name = value
			}
		}
		policies = append(policies, Policy{ID: id, Name: name})
	}
	slices.SortFunc(policies, func(a, b Policy) int { return strings.Compare(a.ID, b.ID) })
	return policies
}

// ParseHosts validates the full configured host table against the validated
// policy catalog. Nil means malformed or inconsistent input.
func ParseHosts(rawHosts json.RawMessage, catalog map[string]json.RawMessage) map[string]string {
	var rows []json.RawMessage
	if json.Unmarshal(rawHosts, &rows) != nil || rows == nil {
		return nil
	}
	hosts := make(map[string]string, len(rows))
	for _, raw := range rows {
		row, ok := DecodeObject(raw)
		if !ok {
			return nil
		}
		value, _ := DecodeString(row["mac"])
		mac, err := net.ParseMAC(value)
		if err != nil || len(mac) != 6 {
			return nil
		}
		key := mac.String()
		if _, duplicate := hosts[key]; duplicate {
			return nil
		}
		var id string
		if policy, present := row["policy"]; present {
			id, ok = DecodeString(policy)
			if !ok || catalog[id] == nil {
				return nil
			}
		}
		hosts[key] = id
	}
	return hosts
}

// ReadDNSHosts fetches and parses static "ip host" entries from NDMS RCI
// within a single Timeout budget. Entries are returned raw for model filtering.
func ReadDNSHosts(ctx context.Context, client *http.Client, baseURL string) ([]DNSHost, string) {
	if client == nil {
		client = NewHTTPClient()
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	raw, reason := readRawResponse(ctx, client, baseURL+DNSHostsPath)
	if reason != "" {
		return nil, reason
	}
	return parseDNSHosts(raw)
}

func parseDNSHosts(raw []byte) ([]DNSHost, string) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, ReasonFormat
	}
	switch trimmed[0] {
	case '[':
		items, ok := decodeArray(raw, MaxDNSHosts)
		if !ok {
			return nil, ReasonFormat
		}
		return decodeDNSHostList(items)
	case '{':
		object, ok := DecodeObject(raw)
		if !ok {
			return nil, ReasonFormat
		}
		if status, exists := object["status"]; exists {
			return nil, statusReason(status)
		}
		if len(object) == 0 {
			return []DNSHost{}, ""
		}
		if rawHosts, exists := object["host"]; exists {
			items, ok := decodeArray(rawHosts, MaxDNSHosts)
			if !ok {
				return nil, ReasonFormat
			}
			return decodeDNSHostList(items)
		}
		if _, hasDomain := object["domain"]; hasDomain {
			host, ok := decodeDNSHostObject(object)
			if !ok {
				return nil, ReasonFormat
			}
			return []DNSHost{host}, ""
		}
		if _, hasAddress := object["address"]; hasAddress {
			host, ok := decodeDNSHostObject(object)
			if !ok {
				return nil, ReasonFormat
			}
			return []DNSHost{host}, ""
		}
		return nil, ReasonFormat
	default:
		return nil, ReasonFormat
	}
}

func decodeDNSHostList(items []json.RawMessage) ([]DNSHost, string) {
	if len(items) > MaxDNSHosts {
		return nil, ReasonFormat
	}
	hosts := make([]DNSHost, 0, len(items))
	for _, raw := range items {
		object, ok := DecodeObject(raw)
		if !ok {
			return nil, ReasonFormat
		}
		host, ok := decodeDNSHostObject(object)
		if !ok {
			return nil, ReasonFormat
		}
		hosts = append(hosts, host)
	}
	return hosts, ""
}

func decodeDNSHostObject(object map[string]json.RawMessage) (DNSHost, bool) {
	domain, ok := DecodeString(object["domain"])
	if !ok {
		return DNSHost{}, false
	}
	address, ok := DecodeString(object["address"])
	if !ok {
		return DNSHost{}, false
	}
	return DNSHost{Domain: domain, Address: address}, true
}

// ReadObject performs a local RCI GET request, owns the response body, and
// returns only stable reason codes on failure.
func ReadObject(ctx context.Context, client *http.Client, url string) (map[string]json.RawMessage, string) {
	raw, reason := readRawResponse(ctx, client, url)
	if reason != "" {
		return nil, reason
	}
	object, ok := DecodeObject(raw)
	if !ok {
		return nil, ReasonFormat
	}
	if status, exists := object["status"]; exists {
		return nil, statusReason(status)
	}
	return object, ""
}

// readRawResponse performs a local RCI GET request with wire size and UTF-8 checks.
func readRawResponse(ctx context.Context, client *http.Client, url string) ([]byte, string) {
	if client == nil {
		client = NewHTTPClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, ReasonRead
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, ReasonRead
	}
	defer resp.Body.Close()
	if reason := httpReason(resp.StatusCode); reason != "" {
		return nil, reason
	}
	if resp.ContentLength > BodyLimit {
		return nil, ReasonFormat
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, BodyLimit+1))
	if err != nil {
		return nil, ReasonRead
	}
	if len(raw) > BodyLimit || !utf8.Valid(raw) {
		return nil, ReasonFormat
	}
	return raw, ""
}

// An unsupported endpoint (501) is an API mismatch, not a read failure.
func httpReason(status int) string {
	switch {
	case status == http.StatusOK:
		return ""
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return ReasonAccess
	case status == http.StatusNotImplemented:
		return ReasonAPI
	case status >= http.StatusInternalServerError:
		return ReasonRead
	}
	return ReasonAPI
}

// An RCI status envelope is not a show payload. Validate its shape without exposing its text.
func statusReason(status json.RawMessage) string {
	var entries []json.RawMessage
	if json.Unmarshal(status, &entries) != nil || len(entries) == 0 {
		return ReasonFormat
	}
	for _, raw := range entries {
		entry, ok := DecodeObject(raw)
		if !ok {
			return ReasonFormat
		}
		level, _ := DecodeString(entry["status"])
		switch level {
		case "error", "warning", "message":
			continue
		}
		return ReasonFormat
	}
	return ReasonAPI
}

// DecodeObject decodes a single JSON object while rejecting duplicate keys
// (including decoded escape collisions) and trailing tokens.
func DecodeObject(raw []byte) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok || fields[key] != nil {
			return nil, false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil, false
		}
		fields[key] = value
	}
	if token, err := dec.Token(); err != nil || token != json.Delim('}') {
		return nil, false
	}
	_, err := dec.Token()
	return fields, err == io.EOF
}

// decodeArray decodes a single JSON array up to maxItems while rejecting trailing tokens.
func decodeArray(raw []byte, maxItems int) ([]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('[') {
		return nil, false
	}
	items := []json.RawMessage{}
	for dec.More() {
		if maxItems > 0 && len(items) >= maxItems {
			return nil, false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil, false
		}
		items = append(items, value)
	}
	if token, err := dec.Token(); err != nil || token != json.Delim(']') {
		return nil, false
	}
	_, err := dec.Token()
	return items, err == io.EOF
}

// DecodeString decodes a JSON string token and rejects null or non-string values.
func DecodeString(raw json.RawMessage) (string, bool) {
	var value string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}
