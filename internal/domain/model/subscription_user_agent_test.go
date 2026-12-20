package model

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	for i, raw := range []string{
		"\t", "Provider\tClient", "Provider\r", "Provider\n", "Provider\r\nX-Injected: yes",
		"\x00", "Provider\x7fClient", " \x7f ", "secret-token\r\n",
	} {
		t.Run(fmt.Sprintf("reject %d", i), func(t *testing.T) {
			got, err := NormalizeSubscriptionUserAgent(raw)
			require.ErrorContains(t, err, "user_agent")
			require.Empty(t, got)
			require.NotContains(t, err.Error(), "secret-token", "validation error echoed the submitted value")
			require.NotContains(t, err.Error(), "Provider", "validation error echoed the submitted value")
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
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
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
			require.ErrorContains(t, err, "user_agent")
			require.ErrorContains(t, err, tc.wantErr)
			require.Empty(t, got)
			require.NotContains(t, err.Error(), "ZZZZ", "validation error echoed the submitted value")
			require.NotContains(t, err.Error(), "YYYY", "validation error echoed the submitted value")
			require.NotContains(t, err.Error(), "\u4e2d", "validation error echoed the submitted value")
		})
	}
}

func TestSubscriptionUserAgentDefaultsValidationAndRoundTrip(t *testing.T) {
	legacy, err := Parse([]byte("subscriptions:\n  - id: feed\n    url: \"https://feed.example/sub\"\n    mode: auto\n"))
	require.NoError(t, err)
	require.Empty(t, legacy.Subscriptions[0].UserAgent, "legacy subscription gained a User-Agent")
	raw, err := legacy.Marshal()
	require.NoError(t, err)
	require.NotContains(t, string(raw), "user_agent", "legacy marshaling emitted user_agent")

	cfg := subscriptionConfig()
	cfg.Subscriptions[0].UserAgent = "  ProviderClient/1.2  "
	cfg.Defaults()
	require.Equal(t, "ProviderClient/1.2", cfg.Subscriptions[0].UserAgent, "defaults did not trim ASCII spaces")
	require.NoError(t, cfg.Validate(), "valid User-Agent rejected")
	raw, err = cfg.Marshal()
	require.NoError(t, err)
	require.Contains(t, string(raw), "user_agent: ProviderClient/1.2", "marshaling lost user_agent")
	parsed, err := Parse(raw)
	require.NoError(t, err)
	require.Equal(t, "ProviderClient/1.2", parsed.Subscriptions[0].UserAgent, "YAML round-trip lost user_agent")
	encoded, err := json.Marshal(cfg.Subscriptions[0])
	require.NoError(t, err)
	require.Contains(t, string(encoded), `"user_agent":"ProviderClient/1.2"`, "JSON round-trip lost user_agent")

	cfg.Subscriptions[0].UserAgent = "   "
	cfg.Defaults()
	require.Empty(t, cfg.Subscriptions[0].UserAgent, "spaces-only User-Agent did not reset")
	raw, err = cfg.Marshal()
	require.NoError(t, err)
	require.NotContains(t, string(raw), "user_agent", "empty User-Agent was not omitted from YAML")
	encoded, err = json.Marshal(cfg.Subscriptions[0])
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "user_agent", "empty User-Agent was not omitted from JSON")

	for _, bad := range []string{"Provider\tClient", "Provider\r\nX-Injected: yes", "\x00", "\x7f"} {
		invalid := subscriptionConfig()
		invalid.Subscriptions[0].UserAgent = bad
		assert.ErrorContains(t, invalid.Validate(), "user_agent", "Validate accepted control User-Agent %q", bad)
	}
	overlong := "  " + strings.Repeat("P", 513) + "  "
	invalid := subscriptionConfig()
	invalid.Subscriptions[0].UserAgent = overlong
	err = invalid.Validate()
	if assert.Error(t, err, "Validate overlong User-Agent") {
		assert.ErrorContains(t, err, "user_agent")
		assert.ErrorContains(t, err, "512 bytes")
		assert.NotContains(t, err.Error(), "PPPP")
	}
}
