package api

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
)

func TestSupportBundleFirewallDiagnostics(t *testing.T) {
	s, d := newServer()
	raw := `{"actor":"watchdog","action":"Interception rules not restored","target":"firewall","result":"error","details":"private-detail","firewall":{"trigger":"netfilter_hook","duration_ms":56,"outcome":"verify_failed","before":{"table":"nat","chain":"PREROUTING","target":"KEENPROXY_TCP","exit_code":1,"reason":"check_failed","error":"private-host: missing rule"},"after":{"table":"mangle","chain":"PREROUTING","target":"KEENPROXY_UDP","exit_code":4,"reason":"command_failed","error":"permission denied private-path"},"apply_error":"private-password","unknown":"private-value"}}`
	var entry journal.Entry
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/audit.jsonl"
	d.journals[journal.Audit] = journal.New(journal.Options{File: path})
	d.journals[journal.Audit].Add(entry)
	d.journals[journal.Audit].Close()
	d.journals[journal.Audit] = journal.New(journal.Options{File: path})
	defer d.journals[journal.Audit].Close()
	w := do(t, s.Handler(), "GET", bundlePath, "", s.Token, lan)
	if w.Code != 200 {
		t.Fatalf("bundle status = %d", w.Code)
	}
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range z.File {
		if f.Name != "journals/audit.jsonl" {
			continue
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "private") {
			t.Fatalf("private diagnostic data leaked: %s", data)
		}
		var got struct {
			Firewall *struct {
				Outcome    string
				Trigger    string
				DurationMS *int64 `json:"duration_ms"`
				Before     struct {
					Table, Chain, Target, Reason, Error string
					ExitCode                            int `json:"exit_code"`
				}
				After struct {
					Target, Error string
					ExitCode      int `json:"exit_code"`
				}
			}
		}
		if err := json.Unmarshal(bytes.TrimSpace(data), &got); err != nil {
			t.Fatal(err)
		}
		if got.Firewall == nil {
			t.Fatalf("diagnostics omitted from ZIP: %s", data)
		}
		fw := got.Firewall
		if fw.Trigger != "netfilter_hook" || fw.DurationMS == nil || *fw.DurationMS != 56 || fw.Outcome != "verify_failed" || fw.Before.Table != "nat" || fw.Before.Chain != "PREROUTING" || fw.Before.Target != "KEENPROXY_TCP" || fw.Before.ExitCode != 1 || fw.Before.Reason != "check_failed" || fw.After.Target != "KEENPROXY_UDP" || fw.After.ExitCode != 4 || fw.After.Error != "permission denied" {
			t.Fatalf("diagnostics changed during export: %s", data)
		}
		return
	}
	t.Fatal("audit journal missing")
}

func TestSupportBundleRetainsJumpInsertionFailureWithoutRawEvidence(t *testing.T) {
	s, d := newServer()
	j := journal.New(journal.Options{File: t.TempDir() + "/audit.jsonl"})
	defer j.Close()
	d.journals[journal.Audit] = j
	want := journal.FirewallCheck{Table: "filter", Chain: "FORWARD", Target: "KEENPROXY_QUIC", ExitCode: 2, Reason: "missing_target"}
	local := want
	local.Error = "private stderr with permission denied"
	j.Add(journal.Entry{
		Actor: "watchdog", Action: "Interception rules not restored", Target: "firewall", Result: "error",
		Firewall: &journal.FirewallEvent{
			Outcome:    "apply_failed",
			Before:     &journal.FirewallCheck{Table: "nat", Chain: "PREROUTING", Target: "KEENPROXY_TCP", ExitCode: 1},
			ApplyError: "private command arguments",
			Insert:     &local,
		},
	})
	w := do(t, s.Handler(), "GET", bundlePath, "", s.Token, lan)
	if w.Code != 200 {
		t.Fatalf("bundle status = %d", w.Code)
	}
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	data, err := fs.ReadFile(z, "journals/audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("private")) {
		t.Fatalf("private insertion evidence leaked: %s", data)
	}
	var got journal.Entry
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	f := got.Firewall
	if f == nil || f.Insert == nil || *f.Insert != want || f.Before == nil || f.Before.ExitCode != 1 {
		t.Fatalf("insertion evidence missing or confused with probe: %s", data)
	}
}

func TestSupportBundleRetainsRestoreFailureWithoutRawEvidence(t *testing.T) {
	s, d := newServer()
	j := journal.New(journal.Options{File: t.TempDir() + "/audit.jsonl"})
	defer j.Close()
	d.journals[journal.Audit] = j
	j.Add(journal.Entry{
		Actor: "user", Action: "Configuration apply failed", Target: "config", Result: "error",
		Details: "iptables-restore: line 33 failed: private-address",
		FirewallApply: &journal.FirewallApplyDiagnostic{
			Restore: &journal.RestoreDiagnostic{
				ExitCode: 1, Line: 33, Table: "mangle", Operation: "append_rule", Chain: "KEENPROXY_UDP", Target: "TPROXY",
			},
			RollbackRestore: &journal.RestoreDiagnostic{
				Wait: true, ExitCode: 999, Line: 12, Table: "private-table", Operation: "private-op", Chain: "private-chain", Target: "private-target",
			},
		},
	})
	w := do(t, s.Handler(), "GET", bundlePath, "", s.Token, lan)
	if w.Code != 200 {
		t.Fatalf("bundle status = %d", w.Code)
	}
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	data, err := fs.ReadFile(z, "journals/audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("private")) {
		t.Fatalf("private restore evidence leaked: %s", data)
	}
	var got journal.Entry
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	f := got.FirewallApply
	want := journal.RestoreDiagnostic{ExitCode: 1, Line: 33, Table: "mangle", Operation: "append_rule", Chain: "KEENPROXY_UDP", Target: "TPROXY"}
	wantRollback := journal.RestoreDiagnostic{Wait: true, ExitCode: -1, Line: 12}
	if f == nil || f.Restore == nil || *f.Restore != want || f.RollbackRestore == nil || *f.RollbackRestore != wantRollback {
		t.Fatalf("restore diagnostics missing or changed: %s", data)
	}
}
