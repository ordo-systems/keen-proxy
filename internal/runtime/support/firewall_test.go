package support

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/stretchr/testify/require"
)

// Old or tampered journal files must never bypass support-bundle redaction.
func TestFirewallRejectsUntrustedMetadata(t *testing.T) {
	for _, tc := range []struct {
		name, payload         string
		wantEvent, wantBefore bool
	}{
		{"legacy", `{}`, false, false},
		{"wrong actor", `{"actor":"private","target":"firewall","firewall":{"outcome":"restored"}}`, false, false},
		{"wrong target", `{"actor":"watchdog","target":"private","firewall":{"outcome":"restored"}}`, false, false},
		{"unknown outcome", `{"actor":"watchdog","target":"firewall","firewall":{"outcome":"private"}}`, false, false},
		{"unknown table", `{"actor":"watchdog","target":"firewall","firewall":{"outcome":"restored","before":{"table":"private","chain":"PREROUTING","target":"KEENPROXY_TCP"}}}`, true, false},
		{"unknown chain", `{"actor":"watchdog","target":"firewall","firewall":{"outcome":"restored","before":{"table":"nat","chain":"private","target":"KEENPROXY_TCP"}}}`, true, false},
		{"unknown target", `{"actor":"watchdog","target":"firewall","firewall":{"outcome":"restored","before":{"table":"nat","chain":"PREROUTING","target":"private"}}}`, true, false},
		{"wrong combination", `{"actor":"watchdog","target":"firewall","firewall":{"outcome":"restored","before":{"table":"filter","chain":"PREROUTING","target":"KEENPROXY_TCP"}}}`, true, false},
		{"wrong insert combination", `{"actor":"watchdog","target":"firewall","firewall":{"outcome":"apply_failed","insert":{"table":"nat","chain":"FORWARD","target":"KEENPROXY_QUIC"}}}`, true, false},
		{"untrusted reason", `{"actor":"watchdog","target":"firewall","firewall":{"outcome":"restored","before":{"table":"nat","chain":"PREROUTING","target":"KEENPROXY_TCP","reason":"private","error":"private","exit_code":999},"apply_error":"private"}}`, true, true},
		{"negative exit", `{"actor":"watchdog","target":"firewall","firewall":{"outcome":"restored","before":{"table":"nat","chain":"PREROUTING","target":"KEENPROXY_TCP","exit_code":-50}}}`, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var e journal.Entry
			require.NoError(t, json.Unmarshal([]byte(tc.payload), &e))
			got := Entry(journal.Audit, e, func(_, _ string) string { return "alias" })
			data, err := json.Marshal(got)
			require.NoError(t, err)
			require.NotContains(t, string(data), "private", "untrusted data retained")
			require.Equal(t, tc.wantEvent, got.Firewall != nil, "unexpected diagnostic event: %s", data)
			if got.Firewall != nil {
				require.Equal(t, tc.wantBefore, got.Firewall.Before != nil, "unexpected check: %s", data)
				require.Nil(t, got.Firewall.Insert, "unexpected insertion: %s", data)
			}
			if tc.wantBefore {
				require.Equal(t, -1, got.Firewall.Before.ExitCode, "metadata was not sanitized: %s", data)
				require.Empty(t, got.Firewall.Before.Reason, "metadata was not sanitized: %s", data)
				require.Empty(t, got.Firewall.Before.Error, "metadata was not sanitized: %s", data)
			}
		})
	}
}

// Normalize out-of-range metadata while preserving every valid process exit.
func TestFirewallExitCodeBounds(t *testing.T) {
	for _, tc := range []struct{ input, want int }{
		{-2, -1}, {-1, -1}, {0, 0}, {1, 1}, {255, 255}, {256, -1},
	} {
		t.Run(fmt.Sprint(tc.input), func(t *testing.T) {
			raw := fmt.Sprintf(`{"actor":"watchdog","target":"firewall","firewall":{"outcome":"restored","before":{"table":"nat","chain":"PREROUTING","target":"KEENPROXY_TCP","exit_code":%d}}}`, tc.input)
			var entry journal.Entry
			require.NoError(t, json.Unmarshal([]byte(raw), &entry))
			got := FirewallEvent(entry)
			require.NotNil(t, got, "exit %d not normalized to %d", tc.input, tc.want)
			require.NotNil(t, got.Before, "exit %d not normalized to %d: %+v", tc.input, tc.want, got)
			require.Equal(t, tc.want, got.Before.ExitCode, "exit %d not normalized to %d: %+v", tc.input, tc.want, got)
		})
	}
}

func TestFirewallTriggerAndTiming(t *testing.T) {
	for _, tc := range []struct{ name, metadata, want string }{
		{"legacy", "", `"outcome":"restored"`},
		{"hook", `,"trigger":"netfilter_hook","duration_ms":0`, `"trigger":"netfilter_hook"`},
		{"fw4", `,"trigger":"fw4_event","duration_ms":7`, `"trigger":"fw4_event"`},
		{"poll", `,"trigger":"watchdog","duration_ms":42`, `"trigger":"watchdog"`},
		{"unknown", `,"trigger":"private-source","duration_ms":-1`, `"outcome":"restored"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var e journal.Entry
			raw := `{"actor":"watchdog","target":"firewall","firewall":{"outcome":"restored"` + tc.metadata + `}}`
			require.NoError(t, json.Unmarshal([]byte(raw), &e))
			got := Entry(journal.Audit, e, func(_, _ string) string { return "alias" })
			data, err := json.Marshal(got)
			require.NoError(t, err)
			text := string(data)
			require.Contains(t, text, tc.want, "invalid recovery metadata")
			require.NotContains(t, text, "private-source", "invalid recovery metadata")
			require.NotContains(t, text, `"duration_ms":-1`, "invalid recovery metadata")
			if tc.name == "hook" {
				require.Contains(t, text, `"duration_ms":0`, "zero duration lost")
			}
			if tc.name == "poll" {
				require.Contains(t, text, `"duration_ms":42`, "duration lost")
			}
			if tc.name == "fw4" {
				require.Contains(t, text, `"duration_ms":7`, "firewall4 event duration lost")
			}
			if tc.name == "legacy" || tc.name == "unknown" {
				require.NotContains(t, text, `"trigger"`, "missing/invalid metadata invented")
				require.NotContains(t, text, `"duration_ms"`, "missing/invalid metadata invented")
			}
		})
	}
}

// A native OpenWrt firewall4 event keeps its own trigger in the archive,
// distinct from the Keenetic NDM hook and the periodic watchdog.
func TestFirewallSanitizesFw4EventTrigger(t *testing.T) {
	var entry journal.Entry
	raw := `{"actor":"watchdog","target":"firewall","firewall":{"trigger":"fw4_event","duration_ms":0,"outcome":"restored","before":{"table":"nat","chain":"PREROUTING","target":"KEENPROXY_TCP","exit_code":1,"reason":"check_failed"}}}`
	require.NoError(t, json.Unmarshal([]byte(raw), &entry))
	got := FirewallEvent(entry)
	require.NotNil(t, got, "firewall4 event dropped")
	require.Equal(t, "fw4_event", got.Trigger, "firewall4 event changed: %+v", got)
	require.NotNil(t, got.DurationMS, "firewall4 event changed: %+v", got)
	require.Equal(t, int64(0), *got.DurationMS, "firewall4 event changed: %+v", got)
	require.NotNil(t, got.Before, "firewall4 event changed: %+v", got)
	data, err := json.Marshal(got)
	require.NoError(t, err)
	require.Contains(t, string(data), `"trigger":"fw4_event"`, "firewall4 trigger missing from archive")

	entry.Firewall.Trigger = "fw4_watcher"
	got = FirewallEvent(entry)
	require.NotNil(t, got, "unknown trigger dropped event")
	require.Empty(t, got.Trigger, "unknown trigger retained: %+v", got)
}
