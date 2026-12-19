package netfilter

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestNFTPreflightDiagnosticOrder(t *testing.T) {
	const (
		inventory = "nft -j -a list tables"
		validate  = "nft -c -f -"
	)
	listErr := errors.New("inventory query failed")
	batchErr := errors.New("batch check failed")
	probeErr := errors.New("capability check failed")
	for _, tc := range []struct {
		name              string
		missingDNS        bool
		output            string
		runErrs           map[string]error
		probeErr, wantErr error
		diagnostic        string
		calls             []string
	}{
		{
			name:       "render diagnostic before inventory",
			missingDNS: true,
			runErrs:    map[string]error{inventory: listErr},
			diagnostic: "missing nftables REDIRECT port",
		},
		{
			name:       "inventory error before checks",
			runErrs:    map[string]error{inventory: listErr, validate: batchErr},
			wantErr:    listErr,
			diagnostic: "list nft tables: ",
			calls:      []string{inventory},
		},
		{
			name:       "inventory reports missing firewall",
			output:     `{"nftables":[]}`,
			runErrs:    map[string]error{validate: batchErr},
			diagnostic: "nftables backend requires the OpenWrt inet fw4 table",
			calls:      []string{inventory},
		},
		{
			name:       "batch diagnostic before optional capability check",
			output:     nftTestFW4Inventory,
			runErrs:    map[string]error{validate: batchErr},
			probeErr:   probeErr,
			wantErr:    batchErr,
			diagnostic: "validate nftables firewall: ",
			calls:      []string{inventory, validate},
		},
		{
			name:       "capability diagnostic after successful batch check",
			output:     nftTestFW4Inventory,
			probeErr:   probeErr,
			wantErr:    probeErr,
			diagnostic: "validate nftables TPROXY capability: ",
			calls:      []string{inventory, validate, validate},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := nftRuntimeTestPlan()
			p.Mode, p.UDPPort, p.FWMark = model.InterceptTProxy, 7902, 0x2400
			if tc.missingDNS {
				p.DNSPort = 0
			}
			r := &nftTestRunner{out: map[string]string{inventory: tc.output}, errs: tc.runErrs, rejectTProxy: tc.probeErr}
			f := &Firewall{Run: r}
			err := f.PreflightNFT(t.Context(), p)
			if err == nil || !strings.HasPrefix(err.Error(), tc.diagnostic) || tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("preflight error = %v; want %q (cause %v)", err, tc.diagnostic, tc.wantErr)
			}
			var got []string
			for _, call := range r.calls {
				got = append(got, call.args)
			}
			if !slices.Equal(got, tc.calls) {
				t.Fatalf("preflight calls = %v; want %v", got, tc.calls)
			}
		})
	}
}
