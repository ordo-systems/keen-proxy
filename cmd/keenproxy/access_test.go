package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrintTokenCustomPathNoMutation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.token")
	const raw = "  panel-token \n"
	require.NoError(t, os.WriteFile(path, []byte(raw), 0o640))
	before, err := os.Stat(path)
	require.NoError(t, err)

	var out bytes.Buffer
	require.NoError(t, printToken(&out, path))
	require.Equal(t, "panel-token\n", out.String(), "stdout")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, raw, string(after), "token file content changed")
	require.Equal(t, before.Mode(), info.Mode(), "token file mode changed")
	_, err = os.Stat(filepath.Join(dir, "token"))
	require.ErrorIs(t, err, os.ErrNotExist, "default token name appeared")
}

func TestPrintTokenMissingDoesNotCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.token")
	var out bytes.Buffer
	err := printToken(&out, path)
	require.Error(t, err)
	require.Empty(t, out.String(), "stdout")
	_, statErr := os.Stat(path)
	require.ErrorIs(t, statErr, os.ErrNotExist, "missing token file was created")
}

func TestPrintTokenEmptyDoesNotMutate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.token")
	const raw = " \n\t"
	require.NoError(t, os.WriteFile(path, []byte(raw), 0o600))
	var out bytes.Buffer
	require.Error(t, printToken(&out, path))
	require.Empty(t, out.String(), "stdout")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, raw, string(got), "empty token file changed")
}

func TestPrintTokenUnreadableDoesNotMutate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locked.token")
	const raw = "secret\n"
	require.NoError(t, os.WriteFile(path, []byte(raw), 0o600))
	require.NoError(t, os.Chmod(path, 0))
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	if _, err := os.ReadFile(path); err == nil {
		t.Skip("process can read mode 000 files")
	}

	var out bytes.Buffer
	require.Error(t, printToken(&out, path))
	require.Empty(t, out.String(), "stdout")
	require.NoError(t, os.Chmod(path, 0o600))
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, raw, string(got), "unreadable token file changed")
}

func TestDiscloseKeyUsesConfiguredTokenFile(t *testing.T) {
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "not-the-default")
	require.NoError(t, os.WriteFile(tokenPath, []byte("configured-token\n"), 0o600))
	cfg := filepath.Join(dir, "config.yaml")
	writeAccessConfig(t, cfg, "192.0.2.9:8086", tokenPath, "br0")

	var out bytes.Buffer
	require.NoError(t, discloseAccess(&out, cfg, true))
	require.Equal(t, "configured-token\n", out.String(), "stdout")
}

func TestDiscloseURLUsesConfiguredLocalInterface(t *testing.T) {
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Name == "eth3" {
			continue
		}
		addrs, err := iface.Addrs()
		require.NoError(t, err)
		var v4 []string
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err == nil && ip.To4() != nil && !ip.IsUnspecified() && !ip.IsMulticast() {
				v4 = append(v4, ip.String())
			}
		}
		if len(v4) != 1 || net.ParseIP(v4[0]).IsLoopback() {
			continue
		}
		config := filepath.Join(t.TempDir(), "config.yaml")
		writeAccessConfig(t, config, "0.0.0.0:9090", "", iface.Name)
		var out bytes.Buffer
		require.NoError(t, discloseAccess(&out, config, false))
		require.Equal(t, "http://"+net.JoinHostPort(v4[0], "9090")+"\n", out.String(), "wrong local interface URL")
		return
	}
	t.Skip("requires a non-loopback LAN interface with a single usable IPv4 address")
}

func TestPanelURL(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.8")
	v6 := netip.MustParseAddr("2001:db8::5")
	link4 := netip.MustParseAddr("169.254.1.1")
	zoned := netip.MustParseAddr("fe80::1").WithZone("br0")
	cases := []struct {
		name      string
		scheme    string
		listen    string
		iface     string
		addrs     []netip.Addr
		lookupErr error
		want      string
		wantErr   string
		lookup    bool
	}{
		{name: "explicit IPv4", listen: "192.0.2.10:8086", want: "http://192.0.2.10:8086\n"},
		{name: "explicit IPv6 exact", listen: "[2001:DB8:0:0::1]:8086", want: "http://[2001:DB8:0:0::1]:8086\n"},
		{name: "explicit zoned IPv6", listen: "[fe80::1%eth0]:8086", want: "http://[fe80::1%25eth0]:8086\n"},
		{name: "explicit zoned IPv6 space", listen: "[fe80::1%eth 0]:8086", want: "http://[fe80::1%25eth%200]:8086\n"},
		{name: "explicit bad zone", listen: "[fe80::1%bad\nzone]:8086", wantErr: "URL"},
		{name: "explicit port 0", listen: "192.0.2.1:0", wantErr: "port is 0"},
		{
			name: "IPv4 wildcard prefers configured IPv4", listen: "0.0.0.0:9090", iface: "lan0",
			addrs: []netip.Addr{v6, link4, v4}, lookup: true, want: "http://192.0.2.8:9090\n",
		},
		{
			name: "IPv4 wildcard does not choose IPv6", listen: "0.0.0.0:8086", iface: "br0",
			addrs: []netip.Addr{v6}, lookup: true, wantErr: "no IPv4",
		},
		{
			name: "IPv6 wildcard brackets", listen: "[::]:8086", iface: "br0",
			addrs: []netip.Addr{v4, v6}, lookup: true, want: "http://[2001:db8::5]:8086\n",
		},
		{
			name: "IPv6 wildcard does not choose IPv4", listen: "[::]:8086", iface: "br0",
			addrs: []netip.Addr{v4}, lookup: true, wantErr: "no IPv6",
		},
		{
			name: "IPv6 wildcard escapes zone", listen: "[::]:8086", iface: "br0",
			addrs: []netip.Addr{zoned}, lookup: true, want: "http://[fe80::1%25br0]:8086\n",
		},
		{
			name: "IPv6 wildcard adds interface zone", listen: "[::]:8086", iface: "br0",
			addrs: []netip.Addr{netip.MustParseAddr("fe80::1")}, lookup: true, want: "http://[fe80::1%25br0]:8086\n",
		},
		{
			name: "HTTPS IPv6 wildcard escapes zone", scheme: "https", listen: "[::]:8086", iface: "br0",
			addrs: []netip.Addr{zoned}, lookup: true, want: "https://[fe80::1%25br0]:8086\n",
		},
		{
			name: "unavailable interface", listen: "0.0.0.0:8086", iface: "missing0",
			lookupErr: errors.New("no such network interface"), lookup: true, wantErr: "missing0",
		},
		{
			name: "no usable address", listen: "0.0.0.0:8086", iface: "br0",
			addrs:  []netip.Addr{netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("224.0.0.1")},
			lookup: true, wantErr: "no IPv4",
		},
		{name: "wildcard port 0", listen: "0.0.0.0:0", iface: "br0", wantErr: "port is 0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			lookup := func(name string) ([]netip.Addr, error) {
				called = true
				assert.Equal(t, tc.iface, name, "lookup interface")
				if tc.lookupErr != nil {
					return nil, tc.lookupErr
				}
				return tc.addrs, nil
			}
			var out bytes.Buffer
			scheme := tc.scheme
			if scheme == "" {
				scheme = "http"
			}
			err := printPanelURL(&out, scheme, tc.listen, tc.iface, lookup)
			assert.Equal(t, tc.lookup, called, "lookup called")
			require.NotContains(t, out.String(), "0.0.0.0", "stdout invented a wildcard")
			require.NotContains(t, out.String(), "[::]", "stdout invented a wildcard")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.Empty(t, out.String(), "stdout")
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, out.String(), "stdout")
			parsed, err := url.Parse(strings.TrimSpace(out.String()))
			require.NoError(t, err, "stdout is not a %s URL without credentials: %q", scheme, out.String())
			require.Equal(t, scheme, parsed.Scheme, "stdout is not a %s URL without credentials: %q", scheme, out.String())
			require.NotEmpty(t, parsed.Host, "stdout is not a %s URL without credentials: %q", scheme, out.String())
			require.Nil(t, parsed.User, "stdout is not a %s URL without credentials: %q", scheme, out.String())
		})
	}
}

func TestAccessConflict(t *testing.T) {
	cases := []struct {
		name                string
		key, url, dry, demo bool
		want                string
	}{
		{name: "key", key: true},
		{name: "url", url: true},
		{name: "daemon flags alone", dry: true, demo: true},
		{name: "key and url", key: true, url: true, want: "-key and -url"},
		{name: "key and dry-run", key: true, dry: true, want: "-dry-run"},
		{name: "url and ui-demo", url: true, demo: true, want: "-ui-demo"},
		{name: "both read-only and daemon", key: true, url: true, dry: true, want: "-key and -url"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := rejectAccessConflict(tc.key, tc.url, tc.dry, tc.demo)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestCLIAccessFlags(t *testing.T) {
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token")
	const raw = "cli-token\n"
	require.NoError(t, os.WriteFile(tokenPath, []byte(raw), 0o600))
	cfg := filepath.Join(dir, "config.yaml")
	writeAccessConfig(t, cfg, "192.0.2.9:8086", tokenPath, "br0")
	ruleSets := filepath.Join(dir, "rule-sets")

	t.Run("key", func(t *testing.T) {
		stdout, stderr, code := runKeenproxy(t, "-key", "-config", cfg, "-rule-sets", ruleSets)
		require.Equal(t, 0, code, "stdout %q stderr %q", stdout, stderr)
		require.Empty(t, stderr, "code %d stdout %q", code, stdout)
		require.Equal(t, "cli-token\n", stdout, "code %d stderr %q", code, stderr)
		assertUntouched(t, tokenPath, raw)
		assertAbsent(t, filepath.Join(dir, "journal"))
		assertAbsent(t, ruleSets)
	})
	t.Run("url", func(t *testing.T) {
		stdout, stderr, code := runKeenproxy(t, "-url", "-config", cfg, "-rule-sets", ruleSets)
		require.Equal(t, 0, code, "stdout %q stderr %q", stdout, stderr)
		require.Empty(t, stderr, "code %d stdout %q", code, stdout)
		require.Equal(t, "http://192.0.2.9:8086\n", stdout, "code %d stderr %q", code, stderr)
		assertAbsent(t, filepath.Join(dir, "journal"))
	})
	t.Run("https URL", func(t *testing.T) {
		tlsPath := filepath.Join(dir, "tls.yaml")
		config := fmt.Sprintf("api: {listen: '192.0.2.9:8086', token_file: %q, tls_cert_file: %q, tls_key_file: %q}\n",
			tokenPath, filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
		require.NoError(t, os.WriteFile(tlsPath, []byte(config), 0o600))
		stdout, stderr, code := runKeenproxy(t, "-url", "-config", tlsPath)
		require.Equal(t, 0, code, "stdout %q stderr %q", stdout, stderr)
		require.Empty(t, stderr, "code %d stdout %q", code, stdout)
		require.Equal(t, "https://192.0.2.9:8086\n", stdout, "code %d stderr %q", code, stderr)
		assertUntouched(t, tokenPath, raw)
		assertAbsent(t, filepath.Join(dir, "journal"))
	})
	t.Run("incomplete TLS config", func(t *testing.T) {
		tlsPath := filepath.Join(dir, "incomplete-tls.yaml")
		const privateValue = "private-fixture-value"
		config := "api: {listen: '" + privateValue + "', tls_key_file: /tmp/key.pem}\n"
		require.NoError(t, os.WriteFile(tlsPath, []byte(config), 0o600))
		stdout, stderr, code := runKeenproxy(t, "-url", "-config", tlsPath)
		require.NotEqual(t, 0, code, "stdout %q stderr %q", stdout, stderr)
		require.Empty(t, stdout, "code %d stderr %q", code, stderr)
		require.Contains(t, stderr, "api.tls_cert_file and api.tls_key_file must be set together")
		require.NotContains(t, stderr, privateValue)
		require.NotContains(t, stderr, "/tmp/key.pem")
	})
	t.Run("missing token", func(t *testing.T) {
		missing := filepath.Join(dir, "absent.token")
		missingCfg := filepath.Join(dir, "missing.yaml")
		writeAccessConfig(t, missingCfg, "192.0.2.9:8086", missing, "br0")
		stdout, stderr, code := runKeenproxy(t, "-key", "-config", missingCfg, "-rule-sets", ruleSets)
		require.NotEqual(t, 0, code, "stdout %q stderr %q", stdout, stderr)
		require.Empty(t, stdout, "code %d stderr %q", code, stderr)
		require.NotEmpty(t, stderr, "code %d stdout %q", code, stdout)
		assertAbsent(t, missing)
		assertAbsent(t, filepath.Join(dir, "journal"))
	})
	t.Run("port 0", func(t *testing.T) {
		portCfg := filepath.Join(dir, "port0.yaml")
		writeAccessConfig(t, portCfg, "192.0.2.9:0", tokenPath, "br0")
		stdout, stderr, code := runKeenproxy(t, "-url", "-config", portCfg)
		require.NotEqual(t, 0, code, "stdout %q stderr %q", stdout, stderr)
		require.Empty(t, stdout, "code %d stderr %q", code, stderr)
		require.Contains(t, stderr, "port is 0")
	})
	for _, args := range [][]string{
		{"-key", "-url", "-config", cfg},
		{"-key", "-dry-run", "-config", cfg},
		{"-url", "-ui-demo", "-config", cfg},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			stdout, stderr, code := runKeenproxy(t, args...)
			require.NotEqual(t, 0, code, "stdout %q stderr %q", stdout, stderr)
			require.Empty(t, stdout, "code %d stderr %q", code, stderr)
			require.NotEmpty(t, stderr, "code %d stdout %q", code, stdout)
			require.NotContains(t, stdout, "cli-token", "conflict disclosed output")
			require.NotContains(t, stdout, "http://", "conflict disclosed output")
			require.NotContains(t, stdout, "sing-box", "conflict disclosed output")
			assertUntouched(t, tokenPath, raw)
			assertAbsent(t, filepath.Join(dir, "journal"))
		})
	}
}

// TestKeenproxyMain is the subprocess entry for CLI flag tests. The parent
// process does not set KEENPROXY_RUN_MAIN, so this test is a no-op there.
func TestKeenproxyMain(t *testing.T) {
	if os.Getenv("KEENPROXY_RUN_MAIN") != "1" {
		return
	}
	args := argsAfterDoubleDash(os.Args)
	os.Args = append([]string{"keenproxy"}, args...)
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	main()
	os.Exit(0)
}

func TestLegacyLoopbackIngressDisclosure(t *testing.T) {
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token")
	const raw = "loopback-token\n"
	require.NoError(t, os.WriteFile(tokenPath, []byte(raw), 0o600))
	cfg := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte(fmt.Sprintf(
		"api: {listen: \"0.0.0.0:9090\", token_file: %q}\nlan: {interface: lo}\n", tokenPath,
	)), 0o600))
	ruleSets := filepath.Join(dir, "rule-sets")
	stdout, stderr, code := runKeenproxy(t, "-key", "-config", cfg, "-rule-sets", ruleSets)
	require.Equal(t, 0, code, "key: stdout %q stderr %q", stdout, stderr)
	require.Empty(t, stderr, "key: code %d stdout %q", code, stdout)
	require.Equal(t, raw, stdout, "key: code %d stderr %q", code, stderr)
	assertUntouched(t, tokenPath, raw)
	assertAbsent(t, ruleSets)

	var out bytes.Buffer
	err := printPanelURL(&out, "http", "0.0.0.0:9090", "lo", func(name string) ([]netip.Addr, error) {
		assert.Equal(t, "lo", name, "lookup interface")
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})
	require.NoError(t, err, "loopback panel URL")
	require.Equal(t, "http://127.0.0.1:9090\n", out.String(), "loopback panel URL")
	if _, err := net.InterfaceByName("lo"); err != nil {
		t.Skip("host has no lo interface name")
	}
	stdout, stderr, code = runKeenproxy(t, "-url", "-config", cfg, "-rule-sets", ruleSets)
	require.Equal(t, 0, code, "url: stdout %q stderr %q", stdout, stderr)
	require.Empty(t, stderr, "url: code %d stdout %q", code, stdout)
	require.Equal(t, "http://127.0.0.1:9090\n", stdout, "url: code %d stderr %q", code, stderr)
	assertUntouched(t, tokenPath, raw)
	assertAbsent(t, ruleSets)
}

func writeAccessConfig(t *testing.T, path, listen, tokenFile, iface string) {
	t.Helper()
	body := fmt.Sprintf("api:\n  listen: %q\n  token_file: %q\nlan:\n  interface: %q\n", listen, tokenFile, iface)
	require.NoError(t, os.WriteFile(path, []byte(body), 0o644))
}

func runKeenproxy(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmdArgs := append([]string{"-test.run=^TestKeenproxyMain$", "--"}, args...)
	cmd := exec.CommandContext(ctx, os.Args[0], cmdArgs...)
	cmd.Env = append(os.Environ(), "KEENPROXY_RUN_MAIN=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	require.NotErrorIs(t, ctx.Err(), context.DeadlineExceeded, "timed out; stdout %q stderr %q", stdout.String(), stderr.String())
	if err == nil {
		return stdout.String(), stderr.String(), 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return stdout.String(), stderr.String(), exitErr.ExitCode()
	}
	require.NoError(t, err)
	return "", "", -1
}

func argsAfterDoubleDash(args []string) []string {
	for i, arg := range args {
		if arg == "--" {
			return args[i+1:]
		}
	}
	return nil
}

func assertUntouched(t *testing.T, path, raw string) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, raw, string(got), "file %s changed", path)
}

func assertAbsent(t *testing.T, path string) {
	t.Helper()
	_, err := os.Stat(path)
	require.ErrorIs(t, err, os.ErrNotExist, "%s exists or could not be checked", path)
}
