package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	ndmsURL         = "http://127.0.0.1:79"
	ndmsCoreSocket  = "/var/run/ndm.core.socket"
	ndmsCatalogPath = "/rci/show/ip/policy"
	ndmsHotspotPath = "/rci/show/rc/ip/hotspot"
	ndmsBodyLimit   = 1 << 20
	ndmsTimeout     = 2 * time.Second // budget for both requests together

	ndmsPlatform = "platform"
	ndmsAPI      = "api"
	ndmsAccess   = "access"
	ndmsFormat   = "format"
	ndmsRead     = "read"
	ndmsMissing  = "policy_missing"
)

// ndmsSnapshot is a validated catalog and configured host table from one poll.
// A present MAC mapped to the empty string is a known host on the default policy.
type ndmsSnapshot struct {
	policies []NDMSPolicy
	hosts    map[string]string
}

func newNDMSClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DisableCompression: true, MaxResponseHeaderBytes: 32 << 10,
			MaxIdleConnsPerHost: 1, IdleConnTimeout: 10 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// The stock NDM socket, not a Linux version or an HTTP response, identifies
// the platform. RCI remains read-only and local even on an NDM platform.
func ndmsPlatformReady() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	info, err := os.Stat(ndmsCoreSocket)
	return err == nil && info.Mode()&os.ModeSocket != 0
}

func newNDMSReader() func(context.Context) (ndmsSnapshot, string) {
	client := newNDMSClient()
	return func(ctx context.Context) (ndmsSnapshot, string) {
		if !ndmsPlatformReady() {
			return ndmsSnapshot{}, ndmsPlatform
		}
		return readNDMSSnapshot(ctx, client, ndmsURL)
	}
}

func readNDMSSnapshot(ctx context.Context, client *http.Client, base string) (ndmsSnapshot, string) {
	ctx, cancel := context.WithTimeout(ctx, ndmsTimeout)
	defer cancel()
	catalog, reason := readNDMSObject(ctx, client, base+ndmsCatalogPath)
	if reason != "" {
		return ndmsSnapshot{}, reason
	}
	policies := parseNDMSPolicies(catalog)
	if policies == nil {
		return ndmsSnapshot{}, ndmsFormat
	}
	hotspot, reason := readNDMSObject(ctx, client, base+ndmsHotspotPath)
	if reason != "" {
		return ndmsSnapshot{}, reason
	}
	hosts := parseNDMSHosts(hotspot["host"], catalog)
	if hosts == nil {
		return ndmsSnapshot{}, ndmsFormat
	}
	return ndmsSnapshot{policies: policies, hosts: hosts}, ""
}

// Nil means an invalid catalog; an empty catalog is a valid result.
func parseNDMSPolicies(catalog map[string]json.RawMessage) []NDMSPolicy {
	policies := make([]NDMSPolicy, 0, len(catalog))
	for id, raw := range catalog {
		row, ok := ndmsObject(raw)
		if !ok || strings.TrimSpace(id) == "" {
			return nil
		}
		name := id
		if description, present := row["description"]; present {
			value, ok := ndmsString(description)
			if !ok {
				return nil
			}
			if strings.TrimSpace(value) != "" {
				name = value
			}
		}
		policies = append(policies, NDMSPolicy{ID: id, Name: name})
	}
	slices.SortFunc(policies, func(a, b NDMSPolicy) int { return strings.Compare(a.ID, b.ID) })
	return policies
}

// Validate the full host table against the validated catalog before publishing it.
func parseNDMSHosts(rawHosts json.RawMessage, catalog map[string]json.RawMessage) map[string]string {
	var rows []json.RawMessage
	if json.Unmarshal(rawHosts, &rows) != nil || rows == nil {
		return nil
	}
	hosts := make(map[string]string, len(rows))
	for _, raw := range rows {
		row, ok := ndmsObject(raw)
		if !ok {
			return nil
		}
		value, _ := ndmsString(row["mac"])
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
			id, ok = ndmsString(policy)
			if !ok || catalog[id] == nil {
				return nil
			}
		}
		hosts[key] = id
	}
	return hosts
}

// readNDMSObject owns the response body and returns only stable reason codes on failure.
func readNDMSObject(ctx context.Context, client *http.Client, url string) (map[string]json.RawMessage, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, ndmsRead
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, ndmsRead
	}
	defer resp.Body.Close()
	if reason := ndmsHTTPReason(resp.StatusCode); reason != "" {
		return nil, reason
	}
	return readNDMSResponseBody(resp)
}

// An unsupported endpoint (501) is an API mismatch, not a read failure.
func ndmsHTTPReason(status int) string {
	switch {
	case status == http.StatusOK:
		return ""
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return ndmsAccess
	case status == http.StatusNotImplemented:
		return ndmsAPI
	case status >= http.StatusInternalServerError:
		return ndmsRead
	}
	return ndmsAPI
}

// Check the declared size before reading; consume at most one byte past the wire limit.
func readNDMSResponseBody(resp *http.Response) (map[string]json.RawMessage, string) {
	if resp.ContentLength > ndmsBodyLimit {
		return nil, ndmsFormat
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, ndmsBodyLimit+1))
	if err != nil {
		return nil, ndmsRead
	}
	if len(raw) > ndmsBodyLimit || !utf8.Valid(raw) {
		return nil, ndmsFormat
	}
	object, ok := ndmsObject(raw)
	if !ok {
		return nil, ndmsFormat
	}
	if status, exists := object["status"]; exists {
		return nil, ndmsStatusReason(status)
	}
	return object, ""
}

// An RCI status envelope is not a show payload. Validate its shape without exposing its text.
func ndmsStatusReason(status json.RawMessage) string {
	var entries []json.RawMessage
	if json.Unmarshal(status, &entries) != nil || len(entries) == 0 {
		return ndmsFormat
	}
	for _, raw := range entries {
		entry, ok := ndmsObject(raw)
		if !ok {
			return ndmsFormat
		}
		level, _ := ndmsString(entry["status"])
		switch level {
		case "error", "warning", "message":
			continue
		}
		return ndmsFormat
	}
	return ndmsAPI
}

// Decoding into a map directly would silently accept duplicate fields,
// including duplicate catalog IDs or contradictory host policy values.
func ndmsObject(raw []byte) (map[string]json.RawMessage, bool) {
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

func ndmsString(raw json.RawMessage) (string, bool) {
	var value string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}
