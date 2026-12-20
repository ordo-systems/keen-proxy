//go:build linux && keenproxy_netns

package daemon

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Run in a fresh router namespace; a second namespace supplies a real
// nonlocal TCP source and the router has no route to the synthetic destination.
func TestRedirectFlowSourceReachesSystemJournal(t *testing.T) {
	const destination = "203.0.113.22:22"
	const source = "192.0.2.10"
	switch os.Getenv("KEENPROXY_REDIRECT_NETNS") {
	case "client":
		conn, err := net.DialTimeout("tcp4", destination, 3*time.Second)
		if err == nil {
			defer conn.Close()
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
			_, err = conn.Read(make([]byte, 1))
		}
		require.True(t, errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET), "intercepted connection did not close after its failed dial: %v", err)
		return
	case "router":
	default:
		t.Skip("requires the isolated REDIRECT integration fixture")
	}

	run := func(name string, args ...string) {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput()
		require.NoError(t, err, "%s %v\n%s", name, args, out)
	}
	const clientNS = "journal-redirect-client"
	run("ip", "netns", "add", clientNS)
	t.Cleanup(func() {
		out, err := exec.Command("ip", "netns", "del", clientNS).CombinedOutput()
		assert.NoError(t, err, "remove client namespace\n%s", out)
	})
	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "kp-journal-lan", "type", "veth", "peer", "name", "kp-journal-host", "netns", clientNS)
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "kp-journal-lan")
	run("ip", "link", "set", "kp-journal-lan", "up")
	run("ip", "-n", clientNS, "addr", "add", source+"/24", "dev", "kp-journal-host")
	run("ip", "-n", clientNS, "link", "set", "kp-journal-host", "up")
	run("ip", "-n", clientNS, "route", "add", "203.0.113.22/32", "via", "192.0.2.1")

	port, reserved := testutil.ReserveTCPRange(t, 32)
	testutil.CloseTCPRange(reserved)
	run("iptables", "-w", "-t", "nat", "-A", "PREROUTING", "-i", "kp-journal-lan", "-p", "tcp",
		"-d", "203.0.113.22", "--dport", "22", "-j", "REDIRECT", "--to-ports", strconv.Itoa(port))

	dir := t.TempDir()
	d := New(Options{RuleSetDir: dir, SingBoxLog: filepath.Join(dir, "native.log")})
	t.Cleanup(func() { d.eng.Close() })
	events, cancel := d.Journal(journal.System).Subscribe()
	defer cancel()
	config := fmt.Sprintf(`{
		"log":{"level":"warn","timestamp":true},
		"inbounds":[{"type":"redirect","tag":"tcp-in","listen":"0.0.0.0","listen_port":%d}],
		"outbounds":[{"type":"direct","tag":"direct"}],
		"route":{"final":"direct"}
	}`, port)
	_, err := d.eng.Apply([]byte(config))
	require.NoError(t, err)

	binary, err := os.Executable()
	require.NoError(t, err)
	run("ip", "netns", "exec", clientNS, "env", "KEENPROXY_REDIRECT_NETNS=client",
		binary, "-test.run=^TestRedirectFlowSourceReachesSystemJournal$", "-test.timeout=8s")

	select {
	case entry := <-events:
		want := "Client connection error from " + source + ": connection: open connection to " + destination + " using outbound/direct[direct]: "
		require.Equal(t, "ERROR", entry.Level, "unexpected System journal entry: %+v", entry)
		require.Equal(t, "sing-box", entry.Source, "unexpected System journal entry: %+v", entry)
		require.True(t, strings.HasPrefix(entry.Message, want), "unexpected System journal entry: %+v", entry)
		require.Contains(t, entry.Message, "network is unreachable", "unexpected System journal entry: %+v", entry)
	case <-time.After(3 * time.Second):
		require.FailNow(t, "the TCP REDIRECT outbound failure did not reach the daemon System journal")
	}
}
