package ndms

import (
	"context"
	"io"
	"net/netip"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const wireGuardInterfacesFixture = `Interface, name = Wireguard6
               id: Wireguard6
             type: Wireguard
      description: Home tunnel
          address: 172.16.6.1
`

// KeeneticOS 5.0 CLI Guide KN-3610 section 3.173.128, with test-safe endpoint values.
const wireGuardServerFixture = `               id: Wireguard6
            index: 6
   interface-name: Wireguard6
             type: Wireguard
          address: 172.16.6.1
             mask: 255.255.255.0
        wireguard:
                       server-owned:
                               peer:
              remote-endpoint-address: 203.0.113.77
`

func TestParseInterfacesInventoryPrecedence(t *testing.T) {
	const raw = `id: unheaded
address: 192.0.2.1
Interface, name = invalid
      description: field before id
               id: ignored
          address: 192.0.2.2
Interface, name = tunnel
               id: repeated
      system-name: wg0
      system-name: wg0
             type: wIREgUARD
        defaultgw: no
      description: Tunnel: primary
          address: 192.0.2.8/24
          address: 192.0.2.4
          address: 192.0.2.8
        wireguard:
                        id: nested
                   address: 192.0.2.3
              server-owned:
Interface, name = shared
             id: other
           type: Ethernet
      defaultgw: yes
        address: 192.0.2.4
Interface, name = shared-again
             id: third
        address: 192.0.2.4
Interface, name = duplicate-id
             id: repeated
    system-name: lan0
    system-name: lan1
    system-name: lan0
    description: discarded
    description: ` + "\x07" + `rejected
           type: Wireguard
           type: Ethernet
      defaultgw: yes
      defaultgw: YES
        address: 0.0.0.0/0
        address: 127.23.1.2/24
        address: 2001:db8::1
        address: ::ffff:192.0.2.10
        address: 192.0.2.11/33
        address: invalid
        address: 192.0.2.6
        address: 192.0.2.7
`
	first := netip.MustParseAddr("192.0.2.8")
	shared := netip.MustParseAddr("192.0.2.4")
	conflict := Interface{Record: 5, SystemName: " "}
	want := map[netip.Addr]Interface{
		first:                            {Record: 2, SystemName: "wg0", Label: "Tunnel: primary", WireGuard: true, AssignedAddrs: []netip.Addr{first, shared}},
		shared:                           {Record: -1, WireGuard: true, DefaultGW: true},
		netip.MustParseAddr("192.0.2.6"): conflict,
		netip.MustParseAddr("192.0.2.7"): conflict,
	}
	if got := ParseInterfaces([]byte(raw)); !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseInterfaces = %+v, want %+v", got, want)
	}
}

func TestParseInterfacesMalformedBoundaryAndErrors(t *testing.T) {
	t.Run("second aligned id discards record", func(t *testing.T) {
		raw := `Interface, name = broken
               id: reused
          address: 192.0.2.1
               id: unexpected
          address: 192.0.2.2
Interface, name = intact
               id: reused
      description: valid
      description: ` + strings.Repeat("x", 254) + `
          address: 192.0.2.3
Interface, name = final
               id: final
             type: Wireguard
      description: ` + strings.Repeat("y", 253) + `
          address: 192.0.2.4`
		want := map[netip.Addr]Interface{
			netip.MustParseAddr("192.0.2.3"): {Record: 2},
			netip.MustParseAddr("192.0.2.4"): {Record: 3, ID: "final", Label: strings.Repeat("y", 253), WireGuard: true},
		}
		if got := ParseInterfaces([]byte(raw)); !reflect.DeepEqual(got, want) {
			t.Fatalf("ParseInterfaces = %+v, want %+v", got, want)
		}
	})

	const head = "Interface, name = lan\n      id: lan\n address: 192.0.2.9\n"
	for _, tc := range []struct {
		name, raw string
		want      map[netip.Addr]Interface
	}{
		{name: "empty"},
		{name: "nonempty without records", raw: "ignored\n", want: map[netip.Addr]Interface{}},
		{name: "configurator error after data", raw: head + "  Configurator   error[123]: failed\n"},
		{name: "error status after data", raw: head + "Error: unavailable\n"},
		{name: "unsupported command", raw: head + "Command not found: show interface\n"},
		{name: "configurator missing", raw: head + "Core::Configurator: not found: show interface\n"},
		{name: "oversized line", raw: head + strings.Repeat("x", 64*1024)},
		{
			name: "error-like description is data",
			raw:  "Interface, name = lan\n         id: lan\n    address: 192.0.2.9\ndescription: error[123]: example\n",
			want: map[netip.Addr]Interface{
				netip.MustParseAddr("192.0.2.9"): {Record: 1, ID: "lan", Label: "error[123]: example"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseInterfaces([]byte(tc.raw)); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseInterfaces = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestParseAndMarkWireGuardServer(t *testing.T) {
	const header = "Interface, name = tunnel\n"
	const base = "          id: tunnel\n        type: Wireguard\n     address: 192.0.2.5/24\n"
	const section = "   wireguard:\n"
	const marker = "                server-owned:\n"
	const secondary = "     address: 192.0.2.6\n"

	for _, tc := range []struct {
		name, raw      string
		discard, owned bool
		hasSecondary   bool
	}{
		{name: "unheaded", raw: base + section + marker, owned: true},
		{name: "single report omits address group", raw: base + secondary + section + marker, owned: true, hasSecondary: true},
		{name: "headers tolerated before id", raw: header + header + base + section + marker, owned: true},
		{name: "heading after fields discards report", raw: base + section + marker + header, discard: true},
		{name: "duplicate id discards report", raw: base + "          id: tunnel\n", discard: true},
		{name: "marker before section", raw: base + marker + section},
		{name: "marker after intervening field", raw: base + section + " description:\n" + marker},
		{name: "scalar wireguard section", raw: base + "   wireguard: enabled\n" + marker},
		{name: "scalar marker", raw: base + section + "                server-owned: yes\n"},
		{name: "marker at top-level column", raw: base + section + "server-owned:\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want map[netip.Addr]Interface
			if !tc.discard {
				entry := Interface{Record: 1, ID: "tunnel", WireGuard: true, VPNServer: tc.owned}
				want = map[netip.Addr]Interface{netip.MustParseAddr("192.0.2.5"): entry}
				if tc.hasSecondary {
					want[netip.MustParseAddr("192.0.2.6")] = entry
				}
			}
			if got := ParseWireGuardServer([]byte(tc.raw)); !reflect.DeepEqual(got, want) {
				t.Fatalf("ParseWireGuardServer = %+v, want %+v", got, want)
			}
		})
	}

	t.Run("mark server matches only verified single WireGuard record", func(t *testing.T) {
		addr := netip.MustParseAddr("172.16.6.1")
		cases := []struct {
			name   string
			inv    string
			report string
			want   bool
		}{
			{"matched", wireGuardInterfacesFixture, wireGuardServerFixture, true},
			{"headed report", wireGuardInterfacesFixture, "Interface, name = Wireguard6\n" + wireGuardServerFixture, true},
			{"wrong id", wireGuardInterfacesFixture, strings.ReplaceAll(wireGuardServerFixture, "Wireguard6", "Wireguard7"), false},
			{"wrong type", wireGuardInterfacesFixture, strings.Replace(wireGuardServerFixture, "type: Wireguard", "type: Ethernet", 1), false},
			{"missing marker", wireGuardInterfacesFixture, strings.Replace(wireGuardServerFixture, "                       server-owned:\n", "", 1), false},
			{"cli error in report", wireGuardInterfacesFixture, wireGuardServerFixture + "Configurator error[852002]: parse error.\n", false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				parsed := ParseInterfaces([]byte(tc.inv))
				MarkWireGuardServer(parsed, []byte(tc.report))
				if parsed[addr].VPNServer != tc.want {
					t.Fatalf("VPNServer = %t, want %t (entry=%+v)", parsed[addr].VPNServer, tc.want, parsed[addr])
				}
			})
		}
	})
}

func TestRunCLIAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		cancelled     bool
		expired       bool
		dispatch      bool
	}{
		{name: "cancelled", command: CmdShowInterfaces, cancelled: true},
		{name: "expired", command: CmdShowWireGuardServer, expired: true},
		{name: "empty-command"},
		{name: "unknown-command", command: "show interface extra"},
		{name: "inventory", command: CmdShowInterfaces, dispatch: true},
		{name: "wireguard", command: CmdShowWireGuardServer, dispatch: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline := time.Now().Add(time.Minute)
			if tc.expired {
				deadline = time.Now().Add(-time.Minute)
			}
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			if tc.cancelled {
				cancel()
			}
			var commandCtx context.Context
			calls := 0
			got := RunCLI(ctx, tc.command, func(child context.Context, program string, args ...string) *exec.Cmd {
				if !tc.dispatch {
					t.Fatalf("rejected request reached dispatch: %q %v", program, args)
				}
				calls++
				commandCtx = child
				if program != DefaultNDMCPath || !slices.Equal(args, []string{"-c", tc.command}) {
					t.Errorf("unexpected dispatch: %q %v", program, args)
				}
				if gotDeadline, ok := child.Deadline(); !ok || !gotDeadline.Equal(deadline) || child.Err() != nil {
					t.Errorf("dispatch lost active request deadline: deadline=%v err=%v", gotDeadline, child.Err())
				}
				return &exec.Cmd{Stdout: io.Discard}
			})
			if got != nil {
				t.Errorf("unavailable output = %q, want nil", got)
			}
			if tc.dispatch {
				if calls != 1 {
					t.Fatalf("dispatch calls = %d, want 1", calls)
				}
				if commandCtx.Err() != context.Canceled || ctx.Err() != nil {
					t.Errorf("command scope must end without canceling request: child=%v parent=%v", commandCtx.Err(), ctx.Err())
				}
			}
		})
	}
}

func TestReadInterfacesFromCLI(t *testing.T) {
	for _, mode := range []string{"ok", "exit", "stderr", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			if mode == "deadline" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Second)
				defer cancel()
			}
			var commands []string
			var sharedDeadline time.Time
			ndm, raw := ReadInterfacesFromCLI(ctx, func(ctx context.Context, program string, args ...string) *exec.Cmd {
				if program != DefaultNDMCPath || len(args) != 2 || args[0] != "-c" {
					t.Fatalf("unexpected command: %q %v", program, args)
				}
				deadline, ok := ctx.Deadline()
				if !ok || (!sharedDeadline.IsZero() && !sharedDeadline.Equal(deadline)) {
					t.Fatal("NDM commands do not share one deadline")
				}
				sharedDeadline = deadline
				commands = append(commands, args[1])
				return ndmcFixtureCommand(ctx, args[1], mode)
			})
			if !reflect.DeepEqual(commands, []string{CmdShowInterfaces, CmdShowWireGuardServer}) {
				t.Fatalf("commands = %v", commands)
			}
			if string(raw) != wireGuardInterfacesFixture {
				t.Fatalf("raw show interface mismatch: got %q", string(raw))
			}
			found := ndm[netip.MustParseAddr("172.16.6.1")]
			if found.Label != "Home tunnel" || found.VPNServer != (mode == "ok") {
				t.Fatalf("metadata after %s = %+v", mode, found)
			}
			if mode == "deadline" && ctx.Err() != context.DeadlineExceeded {
				t.Fatalf("server command did not use request deadline: %v", ctx.Err())
			}
		})
	}

	t.Run("skips wireguard-server when no WireGuard interface present", func(t *testing.T) {
		const lanOnly = "Interface, name = Bridge0\n               id: Bridge0\n             type: Bridge\n          address: 192.168.1.1\n"
		var commands []string
		ndm, raw := ReadInterfacesFromCLI(context.Background(), func(ctx context.Context, _ string, args ...string) *exec.Cmd {
			commands = append(commands, args[1])
			return exec.CommandContext(ctx, "/bin/sh", "-c", `printf '%s' "$1"`, "ndm-fixture", lanOnly)
		})
		if !reflect.DeepEqual(commands, []string{CmdShowInterfaces}) {
			t.Fatalf("commands = %v, want only %q", commands, CmdShowInterfaces)
		}
		if string(raw) != lanOnly || ndm[netip.MustParseAddr("192.168.1.1")].ID != "Bridge0" {
			t.Fatalf("unexpected parsed result: %+v", ndm)
		}
	})
}

func ndmcFixtureCommand(ctx context.Context, command, mode string) *exec.Cmd {
	script := `printf '%s' "$1"`
	output := wireGuardInterfacesFixture
	switch command {
	case CmdShowInterfaces:
	case CmdShowWireGuardServer:
		output = wireGuardServerFixture
		switch mode {
		case "exit":
			script += "; exit 1"
		case "stderr":
			script += "; echo 'Configurator error[852002]: argument parse error.' >&2"
		case "deadline":
			script += "; exec sleep 3"
		}
	default:
		script = "exit 1"
	}
	return exec.CommandContext(ctx, "/bin/sh", "-c", script, "ndm-fixture", output)
}
