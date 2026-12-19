package support

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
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
			if err := json.Unmarshal([]byte(tc.payload), &e); err != nil {
				t.Fatal(err)
			}
			got := Entry(journal.Audit, e, func(_, _ string) string { return "alias" })
			data, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "private") {
				t.Fatalf("untrusted data retained: %s", data)
			}
			if (got.Firewall != nil) != tc.wantEvent {
				t.Fatalf("unexpected diagnostic event: %s", data)
			}
			if got.Firewall != nil && (got.Firewall.Before != nil) != tc.wantBefore {
				t.Fatalf("unexpected check: %s", data)
			}
			if got.Firewall != nil && got.Firewall.Insert != nil {
				t.Fatalf("unexpected insertion: %s", data)
			}
			if tc.wantBefore && (got.Firewall.Before.ExitCode != -1 || got.Firewall.Before.Reason != "" || got.Firewall.Before.Error != "") {
				t.Fatalf("metadata was not sanitized: %s", data)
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
			if err := json.Unmarshal([]byte(raw), &entry); err != nil {
				t.Fatal(err)
			}
			got := FirewallEvent(entry)
			if got == nil || got.Before == nil || got.Before.ExitCode != tc.want {
				t.Fatalf("exit %d not normalized to %d: %+v", tc.input, tc.want, got)
			}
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
			if err := json.Unmarshal([]byte(raw), &e); err != nil {
				t.Fatal(err)
			}
			got := Entry(journal.Audit, e, func(_, _ string) string { return "alias" })
			data, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			text := string(data)
			if !strings.Contains(text, tc.want) || strings.Contains(text, "private-source") || strings.Contains(text, `"duration_ms":-1`) {
				t.Fatalf("invalid recovery metadata: %s", data)
			}
			if tc.name == "hook" && !strings.Contains(text, `"duration_ms":0`) {
				t.Fatalf("zero duration lost: %s", data)
			}
			if tc.name == "poll" && !strings.Contains(text, `"duration_ms":42`) {
				t.Fatalf("duration lost: %s", data)
			}
			if tc.name == "fw4" && !strings.Contains(text, `"duration_ms":7`) {
				t.Fatalf("firewall4 event duration lost: %s", data)
			}
			if (tc.name == "legacy" || tc.name == "unknown") && (strings.Contains(text, `"trigger"`) || strings.Contains(text, `"duration_ms"`)) {
				t.Fatalf("missing/invalid metadata invented: %s", data)
			}
		})
	}
}

// A native OpenWrt firewall4 event keeps its own trigger in the archive,
// distinct from the Keenetic NDM hook and the periodic watchdog.
func TestFirewallSanitizesFw4EventTrigger(t *testing.T) {
	var entry journal.Entry
	raw := `{"actor":"watchdog","target":"firewall","firewall":{"trigger":"fw4_event","duration_ms":0,"outcome":"restored","before":{"table":"nat","chain":"PREROUTING","target":"KEENPROXY_TCP","exit_code":1,"reason":"check_failed"}}}`
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		t.Fatal(err)
	}
	got := FirewallEvent(entry)
	if got == nil || got.Trigger != "fw4_event" || got.DurationMS == nil || *got.DurationMS != 0 || got.Before == nil {
		t.Fatalf("firewall4 event dropped or changed: %+v", got)
	}
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"trigger":"fw4_event"`) {
		t.Fatalf("firewall4 trigger missing from archive: %s", data)
	}

	entry.Firewall.Trigger = "fw4_watcher"
	if got := FirewallEvent(entry); got == nil || got.Trigger != "" {
		t.Fatalf("unknown trigger retained: %+v", got)
	}
}
