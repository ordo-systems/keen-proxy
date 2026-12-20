package support

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewArchiveAliasesNormalizesAndIsolatesArchives(t *testing.T) {
	a1 := NewArchiveAliases()
	a2 := NewArchiveAliases()

	require.Empty(t, a1("host", ""), "special passthrough values were unexpectedly aliased")
	require.Equal(t, "direct", a1("connection", "direct"), "special passthrough values were unexpectedly aliased")
	require.Equal(t, "block", a1("connection", "block"), "special passthrough values were unexpectedly aliased")
	require.Equal(t, a1("host", "example.com"), a1("host", "Example.COM."), "host normalization produced different aliases")
	require.Equal(t, a1("ip", "::ffff:192.0.2.1"), a1("host", "192.0.2.1"), "IP literal in host namespace did not normalize to ip namespace")
	ipAlias := a1("host", "192.0.2.1")
	require.True(t, strings.HasPrefix(ipAlias, "ip-"), "IP literal host alias = %q, want ip- prefix", ipAlias)
	require.NotEqual(t, a2("connection", "vpn-main"), a1("connection", "vpn-main"), "separate archives produced identical aliases")
}

func TestWriteBundleStreamsSanitizedArchive(t *testing.T) {
	cfg := &model.Config{
		SchemaVersion: 1,
		LAN:           model.LAN{Interface: "br0", WAN: "eth3"},
		Connections:   []model.Connection{{ID: "private-vpn", Type: model.ConnLink, Link: "vless://secret@private.example:443"}},
	}
	now := time.Date(2026, 4, 5, 12, 34, 56, 789_000_000, time.UTC)
	st := daemon.Status{
		Started: now.Add(-time.Hour),
		Mode:    "tproxy",
		Health: map[string]daemon.ConnHealth{
			"private-vpn": {OK: false, Checked: now, Latency: 42, Error: "dial tcp private.example: i/o timeout"},
		},
		Failover: map[string]daemon.FailoverInfo{
			"private-vpn": {Active: "direct"},
		},
	}
	jAudit := journal.New(journal.Options{Memory: 4})
	jAudit.Add(journal.Entry{Actor: "user", Action: "Apply configuration", Target: "config", Result: "ok"})

	var buf bytes.Buffer
	err := WriteBundle(context.Background(), &buf, BundleInput{
		Config:           cfg,
		Status:           st,
		Build:            map[string]any{"variant": "full", "arch": "test"},
		InstalledRelease: "v1.2.3",
		GeneratedAt:      now,
		Journals: func(k journal.Kind) *journal.Journal {
			if k == journal.Audit {
				return jAudit
			}
			return nil
		},
	})
	require.NoError(t, err, "WriteBundle failed")

	z, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	require.NoError(t, err)
	files := make(map[string]string, len(z.File))
	for _, f := range z.File {
		r, err := f.Open()
		require.NoError(t, err)
		raw, err := io.ReadAll(r)
		r.Close()
		require.NoError(t, err)
		files[f.Name] = string(raw)
	}
	require.Equal(t, BundleReadme, files["README.txt"], "README.txt content mismatch")
	for name, content := range files {
		assert.NotContains(t, content, "private-vpn", "%s leaked private data", name)
		assert.NotContains(t, content, "private.example", "%s leaked private data", name)
		assert.NotContains(t, content, "secret", "%s leaked private data", name)
	}
	var statusDoc map[string]any
	require.NoError(t, json.Unmarshal([]byte(files["status.json"]), &statusDoc))
	require.Equal(t, float64(1), statusDoc["archive_format"], "unexpected status.json metadata: %+v", statusDoc)
	require.Equal(t, "v1.2.3", statusDoc["installed_release"], "unexpected status.json metadata: %+v", statusDoc)
	require.Equal(t, "2026-04-05T12:34:56Z", statusDoc["generated_at"], "unexpected status.json metadata: %+v", statusDoc)
	require.Equal(t, "tproxy", statusDoc["mode"], "unexpected status.json metadata: %+v", statusDoc)
	require.Contains(t, files["status.json"], `"error_class": "timeout"`, "health error_class missing")
	require.Contains(t, files["journals/audit.jsonl"], `"Apply configuration"`, "audit entry missing")
	require.Contains(t, files, "journals/routes.jsonl", "empty routes journal member missing")
}

func TestWriteBundleRejectsNilConfigAndRespectsContextCancellation(t *testing.T) {
	var buf bytes.Buffer
	require.Error(t, WriteBundle(context.Background(), &buf, BundleInput{}), "expected error for nil Config")

	j := journal.New(journal.Options{Memory: 4})
	j.Add(journal.Entry{Actor: "system", Action: "Start keenProxy", Target: "core", Result: "ok"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	buf.Reset()
	err := WriteBundle(ctx, &buf, BundleInput{
		Config: &model.Config{SchemaVersion: 1},
		Journals: func(k journal.Kind) *journal.Journal {
			if k == journal.Audit {
				return j
			}
			return nil
		},
	})
	require.Error(t, err, "expected context cancellation error")
}
