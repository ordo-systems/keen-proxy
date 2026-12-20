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
)

func TestNewArchiveAliasesNormalizesAndIsolatesArchives(t *testing.T) {
	a1 := NewArchiveAliases()
	a2 := NewArchiveAliases()

	if a1("host", "") != "" || a1("connection", "direct") != "direct" || a1("connection", "block") != "block" {
		t.Fatal("special passthrough values were unexpectedly aliased")
	}
	if a1("host", "Example.COM.") != a1("host", "example.com") {
		t.Fatal("host normalization produced different aliases")
	}
	if a1("host", "192.0.2.1") != a1("ip", "::ffff:192.0.2.1") {
		t.Fatal("IP literal in host namespace did not normalize to ip namespace")
	}
	if !strings.HasPrefix(a1("host", "192.0.2.1"), "ip-") {
		t.Fatalf("IP literal host alias = %q, want ip- prefix", a1("host", "192.0.2.1"))
	}
	if a1("connection", "vpn-main") == a2("connection", "vpn-main") {
		t.Fatal("separate archives produced identical aliases")
	}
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
	if err != nil {
		t.Fatalf("WriteBundle failed: %v", err)
	}

	z, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string, len(z.File))
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = string(raw)
	}
	if files["README.txt"] != BundleReadme {
		t.Fatal("README.txt content mismatch")
	}
	for name, content := range files {
		if strings.Contains(content, "private-vpn") || strings.Contains(content, "private.example") || strings.Contains(content, "secret") {
			t.Errorf("%s leaked private data: %s", name, content)
		}
	}
	var statusDoc map[string]any
	if err := json.Unmarshal([]byte(files["status.json"]), &statusDoc); err != nil {
		t.Fatal(err)
	}
	if statusDoc["archive_format"] != float64(1) || statusDoc["installed_release"] != "v1.2.3" ||
		statusDoc["generated_at"] != "2026-04-05T12:34:56Z" || statusDoc["mode"] != "tproxy" {
		t.Fatalf("unexpected status.json metadata: %+v", statusDoc)
	}
	if !strings.Contains(files["status.json"], `"error_class": "timeout"`) {
		t.Fatalf("health error_class missing: %s", files["status.json"])
	}
	if !strings.Contains(files["journals/audit.jsonl"], `"Apply configuration"`) {
		t.Fatalf("audit entry missing: %s", files["journals/audit.jsonl"])
	}
	if _, ok := files["journals/routes.jsonl"]; !ok {
		t.Fatal("empty routes journal member missing")
	}
}

func TestWriteBundleRejectsNilConfigAndRespectsContextCancellation(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteBundle(context.Background(), &buf, BundleInput{}); err == nil {
		t.Fatal("expected error for nil Config")
	}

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
	if err == nil {
		t.Fatal("expected context cancellation error")
	}
}
