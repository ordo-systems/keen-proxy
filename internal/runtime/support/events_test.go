package support

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
)

func TestEntryArchiveEnvelope(t *testing.T) {
	entry := journal.Entry{
		ID:     17,
		Time:   time.Date(2026, 3, 4, 9, 55, 30, 750_000_000, time.FixedZone("fixture", 3*3600+30*60)),
		Count:  4,
		Level:  "INFO",
		Source: "keenproxy",
	}
	data, err := json.Marshal(Entry(journal.System, entry, func(_, _ string) string { return "fixture" }))
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		ID    uint64 `json:"id"`
		Time  string `json:"time"`
		Count int    `json:"count"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.ID != 17 || envelope.Time != "2026-03-04T06:25:30Z" || envelope.Count != 4 {
		t.Errorf("archive envelope = %+v, want ID 17, UTC time 2026-03-04T06:25:30Z, count 4", envelope)
	}
}

func TestEntrySanitizesRoutesAuditAndSystem(t *testing.T) {
	alias := func(kind, value string) string { return kind + ":" + value }

	t.Run("routes", func(t *testing.T) {
		e := Entry(journal.Routes, journal.Entry{
			Client:          "192.0.2.10:54321",
			ClientName:      "Private Laptop",
			Host:            "private.example",
			IP:              "198.51.100.7",
			Outbound:        "vpn-main",
			Network:         "tcp",
			DestinationPort: 443,
			Rule:            "DNS IP fallback: group «Streaming»",
		}, alias)
		if e.ClientName != "" || e.Client != "ip:192.0.2.10" || e.Host != "host:private.example" ||
			e.IP != "ip:198.51.100.7" || e.Outbound != "connection:vpn-main" || e.Network != "tcp" ||
			e.DestinationPort != 443 || e.Rule != "DNS IP fallback: group:Streaming" {
			t.Fatalf("unexpected route entry: %+v", e)
		}

		unknownRule := Entry(journal.Routes, journal.Entry{
			Network: "icmp",
			Rule:    "custom private rule",
		}, alias)
		if unknownRule.Network != "" || unknownRule.Rule != "rule:custom private rule" {
			t.Fatalf("unexpected fallback route entry: %+v", unknownRule)
		}
	})

	t.Run("audit", func(t *testing.T) {
		unknown := Entry(journal.Audit, journal.Entry{
			Actor:   "private-actor",
			Action:  "Private action",
			Result:  "private-result",
			Target:  "vpn-1",
			Details: "dial tcp 198.51.100.1:443: i/o timeout",
		}, alias)
		if unknown.Actor != "" || unknown.Action != "Other audit event" || unknown.Result != "" ||
			unknown.Target != "connection:vpn-1" || unknown.Details != "timeout" {
			t.Fatalf("unexpected audit entry: %+v", unknown)
		}

		autoload := Entry(journal.Audit, journal.Entry{
			Actor:   "user",
			Action:  daemon.FirmwareModuleAutoloadAction,
			Target:  "tproxy",
			Result:  "ok",
			Details: "enabled=true (from 192.0.2.5)",
		}, alias)
		if autoload.Target != "tproxy" || autoload.Details != "enabled=true" {
			t.Fatalf("unexpected autoload entry: %+v", autoload)
		}
	})

	t.Run("system", func(t *testing.T) {
		if got := SystemEvent("sing-box core restarted: handshake failed with private-host"); got != "sing-box core restarted: handshake failed" {
			t.Fatalf("SystemEvent = %q", got)
		}
		if got := SystemEvent("unrecognized private message with no known class"); got != "Other system event" {
			t.Fatalf("SystemEvent fallback = %q", got)
		}
		if got := FailureClass("TLS CERTIFICATE verify failed"); got != "certificate error" {
			t.Fatalf("FailureClass = %q", got)
		}
		if strings.Contains(SystemEvent("connect to secret.internal: connection refused"), "secret") {
			t.Fatal("SystemEvent leaked raw message text")
		}
	})
}
