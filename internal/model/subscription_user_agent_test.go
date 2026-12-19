package model

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestNormalizeSubscriptionUserAgent(t *testing.T) {
	for _, tc := range []struct {
		name, raw, want string
	}{
		{"empty", "", ""},
		{"spaces only", "   ", ""},
		{"trim ascii spaces", "  ProviderClient/1.2  ", "ProviderClient/1.2"},
		{"inner spaces", "Provider Client/1.2 (Linux)", "Provider Client/1.2 (Linux)"},
		{"non-ascii visible text", "\u041a\u043b\u0438\u0435\u043d\u0442/1.0", "\u041a\u043b\u0438\u0435\u043d\u0442/1.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeSubscriptionUserAgent(tc.raw)
			if err != nil || got != tc.want {
				t.Fatalf("NormalizeSubscriptionUserAgent(%q) = %q, %v; want %q, nil", tc.raw, got, err, tc.want)
			}
		})
	}
	for i, raw := range []string{
		"\t", "Provider\tClient", "Provider\r", "Provider\n", "Provider\r\nX-Injected: yes",
		"\x00", "Provider\x7fClient", " \x7f ", "secret-token\r\n",
	} {
		t.Run(fmt.Sprintf("reject %d", i), func(t *testing.T) {
			got, err := NormalizeSubscriptionUserAgent(raw)
			if err == nil || got != "" || !strings.Contains(err.Error(), "user_agent") {
				t.Fatalf("NormalizeSubscriptionUserAgent(%q) = %q, %v; want user_agent error", raw, got, err)
			}
			if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "Provider") {
				t.Fatalf("validation error echoed the submitted value: %v", err)
			}
		})
	}
}

func TestNormalizeSubscriptionUserAgentLengthLimit(t *testing.T) {
	const limit = 512
	ascii := strings.Repeat("a", limit)
	multibyte := strings.Repeat("\u0416", limit/2) // Cyrillic Zhe, 2 UTF-8 bytes each.
	for _, tc := range []struct{ name, raw, want string }{
		{"ascii at limit", ascii, ascii},
		{"trimmed at limit", "  " + ascii + "  ", ascii},
		{"multibyte at limit", multibyte, multibyte},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeSubscriptionUserAgent(tc.raw)
			if err != nil || got != tc.want {
				t.Fatalf("NormalizeSubscriptionUserAgent(%s) = %q, %v; want %q, nil", tc.name, got, err, tc.want)
			}
		})
	}
	for _, tc := range []struct{ name, raw, wantErr string }{
		{"ascii over limit", strings.Repeat("Z", limit+1), "512 bytes"},
		{"trimmed over limit", "  " + strings.Repeat("Y", limit+1) + "  ", "512 bytes"},
		{"multibyte over limit", strings.Repeat("\u4e2d", 171), "512 bytes"}, // 171 runes, 513 bytes.
		{"control before length", strings.Repeat("Z", limit+1) + "\n", "control characters"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeSubscriptionUserAgent(tc.raw)
			if err == nil || got != "" || !strings.Contains(err.Error(), "user_agent") ||
				!strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("NormalizeSubscriptionUserAgent(%s) = %d bytes, %v; want user_agent %q error", tc.name, len(got), err, tc.wantErr)
			}
			if strings.Contains(err.Error(), "ZZZZ") || strings.Contains(err.Error(), "YYYY") ||
				strings.Contains(err.Error(), "\u4e2d") {
				t.Fatalf("validation error echoed the submitted value: %v", err)
			}
		})
	}
}

func TestSubscriptionUserAgentDefaultsValidationAndRoundTrip(t *testing.T) {
	legacy, err := Parse([]byte("subscriptions:\n  - id: feed\n    url: \"https://feed.example/sub\"\n    mode: auto\n"))
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Subscriptions[0].UserAgent != "" {
		t.Fatalf("legacy subscription gained a User-Agent: %q", legacy.Subscriptions[0].UserAgent)
	}
	raw, err := legacy.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "user_agent") {
		t.Fatalf("legacy marshaling emitted user_agent:\n%s", raw)
	}

	cfg := subscriptionConfig()
	cfg.Subscriptions[0].UserAgent = "  ProviderClient/1.2  "
	cfg.Defaults()
	if got := cfg.Subscriptions[0].UserAgent; got != "ProviderClient/1.2" {
		t.Fatalf("defaults did not trim ASCII spaces: %q", got)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid User-Agent rejected: %v", err)
	}
	raw, err = cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "user_agent: ProviderClient/1.2") {
		t.Fatalf("marshaling lost user_agent:\n%s", raw)
	}
	parsed, err := Parse(raw)
	if err != nil || parsed.Subscriptions[0].UserAgent != "ProviderClient/1.2" {
		t.Fatalf("YAML round-trip lost user_agent: %+v, %v", parsed, err)
	}
	encoded, err := json.Marshal(cfg.Subscriptions[0])
	if err != nil || !strings.Contains(string(encoded), `"user_agent":"ProviderClient/1.2"`) {
		t.Fatalf("JSON round-trip lost user_agent: %s, %v", encoded, err)
	}

	cfg.Subscriptions[0].UserAgent = "   "
	cfg.Defaults()
	if cfg.Subscriptions[0].UserAgent != "" {
		t.Fatalf("spaces-only User-Agent did not reset: %q", cfg.Subscriptions[0].UserAgent)
	}
	raw, err = cfg.Marshal()
	if err != nil || strings.Contains(string(raw), "user_agent") {
		t.Fatalf("empty User-Agent was not omitted from YAML: %s, %v", raw, err)
	}
	encoded, err = json.Marshal(cfg.Subscriptions[0])
	if err != nil || strings.Contains(string(encoded), "user_agent") {
		t.Fatalf("empty User-Agent was not omitted from JSON: %s, %v", encoded, err)
	}

	for _, bad := range []string{"Provider\tClient", "Provider\r\nX-Injected: yes", "\x00", "\x7f"} {
		invalid := subscriptionConfig()
		invalid.Subscriptions[0].UserAgent = bad
		if err := invalid.Validate(); err == nil || !strings.Contains(err.Error(), "user_agent") {
			t.Errorf("Validate accepted control User-Agent %q: %v", bad, err)
		}
	}
	overlong := "  " + strings.Repeat("P", 513) + "  "
	invalid := subscriptionConfig()
	invalid.Subscriptions[0].UserAgent = overlong
	if err := invalid.Validate(); err == nil || !strings.Contains(err.Error(), "user_agent") ||
		!strings.Contains(err.Error(), "512 bytes") || strings.Contains(err.Error(), "PPPP") {
		t.Errorf("Validate overlong User-Agent: %v", err)
	}
}
