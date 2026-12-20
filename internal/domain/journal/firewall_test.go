package journal

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFirewallProbeReloadsFromPersistedJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	record := `{"id":1,"actor":"watchdog","target":"firewall","firewall":{"outcome":"verify_failed","before":{"table":"nat","chain":"PREROUTING","target":"KEENPROXY_NAT","exit_code":1,"reason":"check_failed","error":"missing jump"},"after":{"table":"mangle","chain":"PREROUTING","target":"KEENPROXY_MANGLE","exit_code":-1,"reason":"execution_failed"}}}`
	require.NoError(t, os.WriteFile(path, []byte(record+"\n"), 0o600))
	j := New(Options{File: path})
	defer j.Close()
	got := j.Find(Query{}, Fields[Audit]).Entries
	require.Len(t, got, 1, "persisted firewall event missing")
	require.NotNil(t, got[0].Firewall, "persisted firewall event missing")
	f := got[0].Firewall
	before := FirewallCheck{Table: "nat", Chain: "PREROUTING", Target: "KEENPROXY_NAT", ExitCode: 1, Reason: "check_failed", Error: "missing jump"}
	after := FirewallCheck{Table: "mangle", Chain: "PREROUTING", Target: "KEENPROXY_MANGLE", ExitCode: -1, Reason: "execution_failed"}
	require.Equal(t, "verify_failed", f.Outcome)
	require.NotNil(t, f.Before)
	require.Equal(t, before, *f.Before)
	require.NotNil(t, f.After)
	require.Equal(t, after, *f.After)
}
