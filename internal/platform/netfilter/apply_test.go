package netfilter

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// fakeRunner records calls and fails -C checks for jumps listed in missing.
type fakeRunner struct {
	calls     []string
	missing   map[string]bool // "table/from/to"
	deleted   map[string]int
	deleteErr error
}

func (r *fakeRunner) Run(_ context.Context, stdin, name string, args ...string) error {
	call := name + " " + strings.Join(args, " ")
	if stdin != "" {
		call += " <stdin>"
	}
	r.calls = append(r.calls, call)
	if len(args) >= 6 && args[0] == "-w" && args[1] == "-t" {
		key := args[2] + "/" + args[4]
		if len(args) >= 7 {
			key += "/" + args[len(args)-1]
		}
		switch args[3] {
		case "-C":
			if r.missing[key] {
				return errors.New("rule missing")
			}
		case "-D":
			if r.deleteErr != nil {
				return r.deleteErr
			}
			if r.deleted[key] >= 2 { // the chain contained two duplicate jumps
				return &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
			}
			r.deleted[key]++
		}
	}
	return nil
}

func TestApplyInsertsOnlyMissingJumps(t *testing.T) {
	r := &fakeRunner{missing: map[string]bool{"nat/PREROUTING/KEENPROXY_DNS": true}}
	f := &Firewall{Run: r, IPTables: "iptables", Restore: "iptables-restore"}
	require.NoError(t, f.Apply(context.Background(), testPlan(model.InterceptRedirect)))
	require.GreaterOrEqual(t, len(r.calls), 2, "restore must preflight before committing, got %v", r.calls)
	require.Equal(t, []string{
		"iptables-restore -w --noflush --test <stdin>",
		"iptables-restore -w --noflush <stdin>",
	}, r.calls[:2], "restore must preflight before committing, got %v", r.calls)
	var inserts []string
	for _, c := range r.calls {
		if strings.Contains(c, " -I ") {
			inserts = append(inserts, c)
		}
	}
	assert.Equal(t, []string{"iptables -w -t nat -I PREROUTING 1 -j KEENPROXY_DNS"}, inserts, "expected insertion of only the DNS jump")
}

func TestApplyDoesNotCommitWhenConntrackPreflightFails(t *testing.T) {
	dir := t.TempDir()
	restore := filepath.Join(dir, "iptables-restore")
	mutation := filepath.Join(dir, "mutated")
	t.Setenv("FIREWALL_MUTATION", mutation)
	const script = `#!/bin/sh
case "$*" in
  '-w --noflush --test') printf "Couldn't load match conntrack\n" >&2; exit 1 ;;
  *) touch "$FIREWALL_MUTATION" ;;
esac
`
	require.NoError(t, os.WriteFile(restore, []byte(script), 0700))
	f := &Firewall{Run: ExecRunner{}, IPTables: restore, Restore: restore}
	app := testPlan(model.InterceptRedirect)
	dns := app
	dns.Sources = nil
	dns.DNSPort = 853
	dns.BlockEncryptedDNS = true
	for _, tc := range []struct {
		name string
		plan Plan
	}{{"application traffic", app}, {"DNS guard only", dns}} {
		t.Run(tc.name, func(t *testing.T) {
			err := f.Apply(t.Context(), tc.plan)
			require.ErrorContains(t, err, "Couldn't load match conntrack")
			_, err = os.Stat(mutation)
			require.ErrorIs(t, err, os.ErrNotExist, "Apply attempted to modify the firewall after preflight failed")
		})
	}
}

func TestApplyLegacyRestoreCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, restoreWithWait, restoreWithoutWait, wantError string
	}{
		{
			name:               "legacy option parser",
			restoreWithWait:    `printf "%s: invalid option -- 'w'\nUsage: iptables-restore\n" "$0" >&2; exit 1`,
			restoreWithoutWait: `cat > "$RESTORE_INPUT"`,
		},
		{
			name:               "musl option parser",
			restoreWithWait:    `printf "%s: unrecognized option: w\n" "$0" >&2; exit 1`,
			restoreWithoutWait: `cat > "$RESTORE_INPUT"`,
		},
		{
			name:               "another unrecognized option is not retried",
			restoreWithWait:    `printf "%s: unrecognized option: noflush\n" "$0" >&2; exit 1`,
			restoreWithoutWait: `cat > "$RESTORE_INPUT"`,
			wantError:          "unrecognized option: noflush",
		},
		{
			name:               "rule error is not an option rejection",
			restoreWithWait:    `printf "iptables-restore: line 7 failed\nrule text: invalid option -- 'w'\n" >&2; exit 1`,
			restoreWithoutWait: `cat > "$RESTORE_INPUT"`,
			wantError:          "line 7 failed",
		},
		{
			name:               "legacy restore still reports rule errors",
			restoreWithWait:    `printf "%s: invalid option -- 'w'\n" "$0" >&2; exit 1`,
			restoreWithoutWait: `printf "iptables-restore: line 7 failed\n" >&2; exit 1`,
			wantError:          "line 7 failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "rules")
			t.Setenv("RESTORE_INPUT", input)
			restore := filepath.Join(dir, "iptables-restore")
			script := `#!/bin/sh
case "$*" in
  '-w --noflush --test') printf "%s: invalid option -- 'w'\n" "$0" >&2; exit 1 ;;
  '--noflush --test') cat >/dev/null ;;
  '-w --noflush') ` + tc.restoreWithWait + ` ;;
  '--noflush') ` + tc.restoreWithoutWait + ` ;;
  *) exit 99 ;;
esac
`
			require.NoError(t, os.WriteFile(restore, []byte(script), 0700))
			iptables := filepath.Join(dir, "iptables")
			require.NoError(t, os.WriteFile(iptables, []byte("#!/bin/sh\n[ \"$1\" = -w ] && [ \"$4\" = -C ]\n"), 0700))
			f := &Firewall{Run: ExecRunner{}, IPTables: iptables, Restore: restore}
			p := testPlan(model.InterceptTProxy)
			err := f.Apply(t.Context(), p)
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				return
			}
			require.NoError(t, err)
			got, err := os.ReadFile(input)
			require.NoError(t, err, "legacy restore did not receive the full firewall plan")
			require.Equal(t, p.Render(), string(got), "legacy restore did not receive the full firewall plan")
		})
	}
}

func TestRemoveDeletesJumpsBeforeChains(t *testing.T) {
	r := &fakeRunner{deleted: map[string]int{}}
	f := &Firewall{Run: r, IPTables: "iptables", Restore: "iptables-restore"}
	require.NoError(t, f.Remove(context.Background(), testPlan(model.InterceptTProxy)))
	firstFlush := -1
	lastDelete := -1
	for i, c := range r.calls {
		if strings.Contains(c, " -D ") {
			lastDelete = i
		}
		if strings.Contains(c, " -F ") && firstFlush < 0 {
			firstFlush = i
		}
	}
	assert.GreaterOrEqual(t, lastDelete, 0, "jumps must be removed before flushing chains: %v", r.calls)
	assert.GreaterOrEqual(t, firstFlush, lastDelete, "jumps must be removed before flushing chains: %v", r.calls)
	assert.Equal(t, 2, r.deleted["nat/PREROUTING/KEENPROXY_DNS"], "all duplicate jumps must be removed: %v", r.deleted)
}

func TestRemovePreservesDetachFailure(t *testing.T) {
	lockErr := errors.New("xtables lock is busy")
	r := &fakeRunner{deleteErr: lockErr}
	f := &Firewall{Run: r, IPTables: "iptables"}
	require.ErrorIs(t, f.Remove(t.Context(), testPlan(model.InterceptTProxy)), lockErr)
	for _, call := range r.calls {
		require.NotContains(t, call, " -F ", "mutated a chain with unconfirmed jump removal: %s", call)
		require.NotContains(t, call, " -X ", "mutated a chain with unconfirmed jump removal: %s", call)
	}
}

func TestDetachLegacyMissingChain(t *testing.T) {
	iptables := filepath.Join(t.TempDir(), "iptables")
	script := "#!/bin/sh\nprintf \"iptables v1.8.9 (legacy): Couldn't load target \\140%s':No such file or directory\\n\" \"$7\" >&2\nexit 2\n"
	require.NoError(t, os.WriteFile(iptables, []byte(script), 0700))
	f := &Firewall{Run: ExecRunner{}, IPTables: iptables}
	require.NoError(t, f.Detach(t.Context(), testPlan(model.InterceptTProxy)), "absent owned chains should already be detached")
}
