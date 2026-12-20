package support

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	require.NoError(t, err)
	var envelope struct {
		ID    uint64 `json:"id"`
		Time  string `json:"time"`
		Count int    `json:"count"`
	}
	require.NoError(t, json.Unmarshal(data, &envelope))
	assert.Equal(t, uint64(17), envelope.ID, "archive envelope: %+v", envelope)
	assert.Equal(t, "2026-03-04T06:25:30Z", envelope.Time, "archive envelope: %+v", envelope)
	assert.Equal(t, 4, envelope.Count, "archive envelope: %+v", envelope)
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
		require.Empty(t, e.ClientName, "unexpected route entry: %+v", e)
		require.Equal(t, "ip:192.0.2.10", e.Client, "unexpected route entry: %+v", e)
		require.Equal(t, "host:private.example", e.Host, "unexpected route entry: %+v", e)
		require.Equal(t, "ip:198.51.100.7", e.IP, "unexpected route entry: %+v", e)
		require.Equal(t, "connection:vpn-main", e.Outbound, "unexpected route entry: %+v", e)
		require.Equal(t, "tcp", e.Network, "unexpected route entry: %+v", e)
		require.Equal(t, uint16(443), e.DestinationPort, "unexpected route entry: %+v", e)
		require.Equal(t, "DNS IP fallback: group:Streaming", e.Rule, "unexpected route entry: %+v", e)

		unknownRule := Entry(journal.Routes, journal.Entry{
			Network: "icmp",
			Rule:    "custom private rule",
		}, alias)
		require.Empty(t, unknownRule.Network, "unexpected fallback route entry: %+v", unknownRule)
		require.Equal(t, "rule:custom private rule", unknownRule.Rule, "unexpected fallback route entry: %+v", unknownRule)
	})

	t.Run("audit", func(t *testing.T) {
		unknown := Entry(journal.Audit, journal.Entry{
			Actor:   "private-actor",
			Action:  "Private action",
			Result:  "private-result",
			Target:  "vpn-1",
			Details: "dial tcp 198.51.100.1:443: i/o timeout",
		}, alias)
		require.Empty(t, unknown.Actor, "unexpected audit entry: %+v", unknown)
		require.Equal(t, "Other audit event", unknown.Action, "unexpected audit entry: %+v", unknown)
		require.Empty(t, unknown.Result, "unexpected audit entry: %+v", unknown)
		require.Equal(t, "connection:vpn-1", unknown.Target, "unexpected audit entry: %+v", unknown)
		require.Equal(t, "timeout", unknown.Details, "unexpected audit entry: %+v", unknown)

		autoload := Entry(journal.Audit, journal.Entry{
			Actor:   "user",
			Action:  daemon.FirmwareModuleAutoloadAction,
			Target:  "tproxy",
			Result:  "ok",
			Details: "enabled=true (from 192.0.2.5)",
		}, alias)
		require.Equal(t, "tproxy", autoload.Target, "unexpected autoload entry: %+v", autoload)
		require.Equal(t, "enabled=true", autoload.Details, "unexpected autoload entry: %+v", autoload)
	})

	t.Run("system", func(t *testing.T) {
		require.Equal(t, "sing-box core restarted: handshake failed", SystemEvent("sing-box core restarted: handshake failed with private-host"))
		require.Equal(t, "Other system event", SystemEvent("unrecognized private message with no known class"))
		require.Equal(t, "certificate error", FailureClass("TLS CERTIFICATE verify failed"))
		require.NotContains(t, SystemEvent("connect to secret.internal: connection refused"), "secret", "SystemEvent leaked raw message text")
	})
}
