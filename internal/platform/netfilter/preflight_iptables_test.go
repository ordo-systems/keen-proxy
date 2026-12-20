package netfilter

import (
	"errors"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestPreflightIPTables(t *testing.T) {
	const (
		iptables = "/configured/bin/iptables"
		restore  = "/configured/bin/iptables-restore"
	)
	missingTable := errors.New("mangle is not operational")
	restoreError := errors.New("legacy restore rejected candidate")
	for _, tc := range []struct {
		name        string
		mode        model.InterceptMode
		dnsPort     uint16
		command     string
		wantErr     error
		wantProbe   []string
		wantRestore bool
	}{
		{name: "redirect with automatic DNS port", mode: model.InterceptRedirect, wantProbe: []string{
			"nat -S PREROUTING", "filter -S FORWARD", "filter -S INPUT",
		}, wantRestore: true},
		{name: "tproxy preserves fixed DNS port", mode: model.InterceptTProxy, dnsPort: 1053, wantProbe: []string{
			"nat -S PREROUTING", "filter -S FORWARD", "filter -S INPUT", "mangle -S PREROUTING",
		}, wantRestore: true},
		{name: "failure to read needed table", mode: model.InterceptTProxy, command: iptables + " -w -t mangle -S PREROUTING", wantErr: missingTable, wantProbe: []string{
			"nat -S PREROUTING", "filter -S FORWARD", "filter -S INPUT", "mangle -S PREROUTING",
		}},
		{name: "restore rejects candidate", mode: model.InterceptRedirect, command: restore + " -w --noflush --test", wantErr: restoreError, wantProbe: []string{
			"nat -S PREROUTING", "filter -S FORWARD", "filter -S INPUT",
		}, wantRestore: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &nftTestRunner{errs: map[string]error{tc.command: tc.wantErr}}
			f := &Firewall{Run: r, IPTables: iptables, Restore: restore}
			p := testPlan(tc.mode)
			p.DNSPort = tc.dnsPort
			err := f.PreflightIPTables(t.Context(), p)
			if tc.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.wantErr)
			}
			var want []string
			for _, probe := range tc.wantProbe {
				want = append(want, iptables+" -w -t "+probe)
			}
			if tc.wantRestore {
				want = append(want, restore+" -w --noflush --test")
			}
			var got []string
			for _, call := range r.calls {
				got = append(got, call.args)
			}
			require.Equal(t, want, got, "commands")
			if tc.wantRestore {
				input := r.calls[len(r.calls)-1].input
				wantPort := "--to-ports 1\n"
				if tc.dnsPort != 0 {
					wantPort = "--to-ports 1053\n"
				}
				require.Contains(t, input, " -j REDIRECT "+wantPort, "restore probe must validate the candidate DNS redirect")
				require.NotContains(t, input, " -j REDIRECT --to-ports 0\n", "restore probe must validate the candidate DNS redirect")
			}
		})
	}
}
