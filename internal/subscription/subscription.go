// Package subscription fetches VPN subscription payloads and parses them into
// connection profiles. It accepts plain or base64 link lists and Clash YAML,
// as well as sing-box JSON outbound collections.
package subscription

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"strings"
	"unicode/utf8"

	"github.com/ordo-systems/keen-proxy/internal/links"
)

// MaxServers bounds one subscription so a hostile or misconfigured feed cannot
// exhaust router memory with outbounds and health probes.
const MaxServers = 256

// Server is one parsed subscription entry: either a connection link or a raw
// sing-box outbound. Exactly one representation is populated.
type Server struct {
	Name     string         `json:"name"`
	Link     string         `json:"link,omitempty"`
	Outbound map[string]any `json:"outbound,omitempty"`
}

// Parse decodes a subscription body into ordered, deduplicated servers.
// Unparseable lines are skipped so provider status banners do not fail a feed;
// an empty result is an error.
func Parse(body []byte) ([]Server, error) {
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\ufeff"))
	if text == "" {
		return nil, fmt.Errorf("subscription response is empty")
	}
	if lower := strings.ToLower(text); strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html") {
		return nil, fmt.Errorf("provider returned a web page instead of a subscription; check the URL or try again")
	}
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		servers, err := parseJSON(text)
		if err == nil || text[0] == '[' || !looksLikeClash(text) {
			return servers, err
		}
		return parseClash(text)
	}
	if looksLikeClash(text) {
		return parseClash(text)
	}
	if decoded, ok := decodeBase64(text); ok {
		text = decoded
		if looksLikeClash(text) {
			return parseClash(text)
		}
	}
	var out []Server
	seen := map[[32]byte]bool{}
	// Scan line by line so the server cap bounds work on hostile feeds too;
	// splitting the whole body first would allocate one entry per line.
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if !strings.Contains(line, "://") {
			continue
		}
		o, err := links.Parse(line)
		if err != nil || !ValidLinkOutbound(o) {
			continue
		}
		key := outboundProfileKey(o)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Server{Name: links.Name(line), Link: line})
		if len(out) >= MaxServers {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("subscription link list could not be read: %w", err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("subscription contains no supported server links")
	}
	return out, nil
}

// decodeBase64 accepts standard and URL alphabets with or without padding,
// ignoring the whitespace some providers insert. Only recognize decoded
// content that looks like a link list or a Clash subscription.
func decodeBase64(text string) (string, bool) {
	stripped := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, text)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		raw, err := enc.DecodeString(stripped)
		if err != nil || !utf8.Valid(raw) {
			continue
		}
		decoded := strings.TrimSpace(strings.TrimPrefix(string(raw), "\ufeff"))
		if strings.Contains(decoded, "://") || looksLikeClash(decoded) {
			return decoded, true
		}
	}
	return "", false
}

// maxJSONEntries bounds how many entries one feed may make the parser scan,
// so a hostile document cannot burn CPU far beyond the server cap.
const maxJSONEntries = 4096

// Bound the data decoded into a Go object tree independently of the feed cap.
const maxJSONEntryBytes = 256 << 10

// parseJSON streams one outbound at a time through the profile allowlist.
// Decoding the whole document first would let an 8 MiB feed allocate far more
// than its wire size in router memory; unsupported types are skipped, never
// forwarded to the engine.
func parseJSON(text string) ([]Server, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("subscription JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil, fmt.Errorf("subscription JSON must be an outbound array or an object with outbounds")
	}
	switch delim {
	case '[':
		servers, err := parseJSONEntries(dec)
		if err != nil {
			return nil, err
		}
		if err := requireJSONEOF(dec); err != nil {
			return nil, err
		}
		return servers, nil
	case '{':
		var servers []Server
		found := false
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("subscription JSON: %w", err)
			}
			key, _ := keyTok.(string)
			if key == "outbounds" {
				arrTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("subscription JSON: %w", err)
				}
				if d, ok := arrTok.(json.Delim); !ok || d != '[' {
					return nil, fmt.Errorf("subscription JSON outbounds must be an array")
				}
				servers, err = parseJSONEntries(dec)
				if err != nil {
					return nil, err
				}
				found = true
				continue
			}
			if err := skipJSONValue(dec); err != nil {
				return nil, fmt.Errorf("subscription JSON: %w", err)
			}
		}
		// Validate the enclosing object too: a document truncated after the
		// outbounds array must not pass as a complete feed.
		closer, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("subscription JSON is truncated: %w", err)
		}
		if d, ok := closer.(json.Delim); !ok || d != '}' {
			return nil, fmt.Errorf("subscription JSON object is not closed")
		}
		if err := requireJSONEOF(dec); err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("subscription JSON has no outbounds array")
		}
		return servers, nil
	default:
		return nil, fmt.Errorf("subscription JSON must be an outbound array or an object with outbounds")
	}
}

func parseJSONEntries(dec *json.Decoder) ([]Server, error) {
	var out []Server
	seen := map[[32]byte]bool{}
	scanned := 0
	capped := false
	var item json.RawMessage
	for dec.More() {
		if scanned >= maxJSONEntries || len(out) >= MaxServers {
			capped = true
			break
		}
		scanned++
		if err := dec.Decode(&item); err != nil {
			return nil, fmt.Errorf("subscription JSON: %w", err)
		}
		if len(item) > maxJSONEntryBytes {
			return nil, fmt.Errorf("subscription JSON profile exceeds %d bytes", maxJSONEntryBytes)
		}
		if item[0] != '{' {
			continue
		}
		var o map[string]any
		if err := json.Unmarshal(item, &o); err != nil {
			// The raw entry is already valid JSON, but a number outside
			// float64's range can still fail to decode into an interface value.
			if _, ok := err.(*json.UnmarshalTypeError); ok {
				continue
			}
			return nil, fmt.Errorf("subscription JSON: %w", err)
		}
		name, _ := o["tag"].(string)
		clean, ok := SanitizeOutbound(o)
		if !ok {
			continue
		}
		key := outboundProfileKey(clean)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Server{Name: name, Outbound: clean})
	}
	// Consume any remaining entries past the cap, then require the closing
	// delimiter. dec.More() reports false on EOF as well as on ']', so a
	// response truncated after one complete outbound must fail here rather
	// than replace the working list with a single server.
	if capped {
		for dec.More() {
			if err := skipJSONValue(dec); err != nil {
				return nil, fmt.Errorf("subscription JSON: %w", err)
			}
		}
	}
	closer, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("subscription JSON is truncated: %w", err)
	}
	if d, ok := closer.(json.Delim); !ok || d != ']' {
		return nil, fmt.Errorf("subscription JSON array is not closed")
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("subscription JSON contains no supported proxy outbounds")
	}
	return out, nil
}

// requireJSONEOF rejects trailing data after a complete top-level value.
func requireJSONEOF(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		if err != nil {
			return fmt.Errorf("subscription JSON: %w", err)
		}
		return fmt.Errorf("subscription JSON has trailing data")
	}
	return nil
}

// skipJSONValue advances past one value without materializing it.
func skipJSONValue(dec *json.Decoder) error {
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
}

// ParseOutbound returns the sing-box outbound for one server without a tag;
// the compiler assigns tags from connection IDs.
func (s Server) ParseOutbound() (links.Outbound, error) {
	if s.Link != "" {
		return links.Parse(s.Link)
	}
	if s.Outbound == nil {
		return nil, fmt.Errorf("server has neither link nor outbound")
	}
	return s.Outbound, nil
}

// profileKey is the process-local HMAC key for matching profiles. It is never
// persisted, and profile digests are never used as external identifiers.
var profileKey = newProfileKey()

func newProfileKey() [sha256.Size]byte {
	var key [sha256.Size]byte
	rand.Read(key[:]) // documented to always fill the buffer
	return key
}

// ProfileKey compares compiled server content within this process. Link
// fragments and query parameter order do not affect the key.
func (s Server) ProfileKey() [32]byte {
	if s.Link != "" {
		if o, err := links.Parse(s.Link); err == nil {
			return outboundProfileKey(o)
		}
		return keyedProfileKey([]byte(s.Link))
	}
	return outboundProfileKey(s.Outbound)
}

// LegacyJSONProfileKey reports the 1.0 projection of a raw profile changed by
// the 1.1 allowlist. It is only for matching old member intent, never for feed
// deduplication or changing the outbound sent to the engine.
func (s Server) LegacyJSONProfileKey() ([32]byte, bool) {
	if s.Link != "" {
		return [32]byte{}, false
	}
	var fields []string
	switch s.Outbound["type"] {
	case "shadowsocks", "vmess", "vless", "trojan", "socks":
		fields = []string{"network"}
	case "hysteria2":
		fields = []string{"hop_interval_max", "bbr_profile"}
	}
	var old map[string]any
	for _, field := range fields {
		if _, ok := s.Outbound[field]; ok {
			if old == nil {
				old = maps.Clone(s.Outbound)
			}
			delete(old, field)
		}
	}
	if old == nil {
		return [32]byte{}, false
	}
	return outboundProfileKey(old), true
}

// outboundProfileKey hashes the canonical JSON form of a compiled outbound
// straight into the HMAC, without an intermediate string. encoding/json sorts
// map keys, so parameter order does not affect the key.
func outboundProfileKey(o map[string]any) [32]byte {
	raw, err := json.Marshal(o)
	if err != nil {
		// Parsed outbounds are always serializable; only a caller-built Server
		// can reach this. Keep even the fallback keyed, never raw content.
		return keyedProfileKey(nil)
	}
	return keyedProfileKey(raw)
}

func keyedProfileKey(raw []byte) [32]byte {
	mac := hmac.New(sha256.New, profileKey[:])
	_, _ = mac.Write(raw)
	var key [32]byte
	mac.Sum(key[:0])
	return key
}
