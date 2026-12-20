package api

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/stretchr/testify/require"
)

func TestSupportBundleFirewallDiagnostics(t *testing.T) {
	s, d := newServer()
	raw := `{"actor":"watchdog","action":"Interception rules not restored","target":"firewall","result":"error","details":"private-detail","firewall":{"trigger":"netfilter_hook","duration_ms":56,"outcome":"verify_failed","before":{"table":"nat","chain":"PREROUTING","target":"KEENPROXY_TCP","exit_code":1,"reason":"check_failed","error":"private-host: missing rule"},"after":{"table":"mangle","chain":"PREROUTING","target":"KEENPROXY_UDP","exit_code":4,"reason":"command_failed","error":"permission denied private-path"},"apply_error":"private-password","unknown":"private-value"}}`
	var entry journal.Entry
	require.NoError(t, json.Unmarshal([]byte(raw), &entry))
	path := t.TempDir() + "/audit.jsonl"
	d.journals[journal.Audit] = journal.New(journal.Options{File: path})
	d.journals[journal.Audit].Add(entry)
	d.journals[journal.Audit].Close()
	d.journals[journal.Audit] = journal.New(journal.Options{File: path})
	defer d.journals[journal.Audit].Close()
	w := do(t, s.Handler(), "GET", bundlePath, "", s.Token, lan)
	require.Equal(t, 200, w.Code, "bundle status")
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	require.NoError(t, err)
	for _, f := range z.File {
		if f.Name != "journals/audit.jsonl" {
			continue
		}
		r, err := f.Open()
		require.NoError(t, err)
		data, err := io.ReadAll(r)
		r.Close()
		require.NoError(t, err)
		require.NotContains(t, string(data), "private", "private diagnostic data leaked: %s", data)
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
		require.NoError(t, json.Unmarshal(bytes.TrimSpace(data), &got))
		require.NotNil(t, got.Firewall, "diagnostics omitted from ZIP: %s", data)
		fw := got.Firewall
		require.Equal(t, "netfilter_hook", fw.Trigger, "diagnostics: %s", data)
		require.NotNil(t, fw.DurationMS, "diagnostics: %s", data)
		require.Equal(t, int64(56), *fw.DurationMS, "diagnostics: %s", data)
		require.Equal(t, "verify_failed", fw.Outcome, "diagnostics: %s", data)
		require.Equal(t, "nat", fw.Before.Table, "diagnostics: %s", data)
		require.Equal(t, "PREROUTING", fw.Before.Chain, "diagnostics: %s", data)
		require.Equal(t, "KEENPROXY_TCP", fw.Before.Target, "diagnostics: %s", data)
		require.Equal(t, 1, fw.Before.ExitCode, "diagnostics: %s", data)
		require.Equal(t, "check_failed", fw.Before.Reason, "diagnostics: %s", data)
		require.Equal(t, "KEENPROXY_UDP", fw.After.Target, "diagnostics: %s", data)
		require.Equal(t, 4, fw.After.ExitCode, "diagnostics: %s", data)
		require.Equal(t, "permission denied", fw.After.Error, "diagnostics: %s", data)
		return
	}
	require.Fail(t, "audit journal missing")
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
	require.Equal(t, 200, w.Code, "bundle status")
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	require.NoError(t, err)
	data, err := fs.ReadFile(z, "journals/audit.jsonl")
	require.NoError(t, err)
	require.NotContains(t, string(data), "private", "private insertion evidence leaked: %s", data)
	var got journal.Entry
	require.NoError(t, json.Unmarshal(data, &got))
	f := got.Firewall
	require.NotNil(t, f, "insertion evidence missing: %s", data)
	require.NotNil(t, f.Insert, "insertion evidence missing: %s", data)
	require.Equal(t, want, *f.Insert, "insertion evidence: %s", data)
	require.NotNil(t, f.Before, "probe missing: %s", data)
	require.Equal(t, 1, f.Before.ExitCode, "probe exit code: %s", data)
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
	require.Equal(t, 200, w.Code, "bundle status")
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	require.NoError(t, err)
	data, err := fs.ReadFile(z, "journals/audit.jsonl")
	require.NoError(t, err)
	require.NotContains(t, string(data), "private", "private restore evidence leaked: %s", data)
	var got journal.Entry
	require.NoError(t, json.Unmarshal(data, &got))
	f := got.FirewallApply
	want := journal.RestoreDiagnostic{ExitCode: 1, Line: 33, Table: "mangle", Operation: "append_rule", Chain: "KEENPROXY_UDP", Target: "TPROXY"}
	wantRollback := journal.RestoreDiagnostic{Wait: true, ExitCode: -1, Line: 12}
	require.NotNil(t, f, "restore diagnostics missing: %s", data)
	require.NotNil(t, f.Restore, "restore diagnostics missing: %s", data)
	require.Equal(t, want, *f.Restore, "restore diagnostics: %s", data)
	require.NotNil(t, f.RollbackRestore, "rollback restore diagnostics missing: %s", data)
	require.Equal(t, wantRollback, *f.RollbackRestore, "rollback restore diagnostics: %s", data)
}
