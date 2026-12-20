package model

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfirmedLANValidation(t *testing.T) {
	const selected = "interface: br0, additional_interfaces: [br1]"
	digest := strings.Repeat("1234567890abcdef", 4)
	for _, tc := range []struct {
		name, lan, entry, want string
	}{
		{"primary ingress", selected, "br0: " + digest, ""},
		{"additional ingress", selected, "br1: " + digest, ""},
		{"unselected ingress", selected, "br2: " + digest, "selected ingress"},
		{"case mismatch", selected, "BR1: " + digest, "selected ingress"},
		{"invalid name", selected, `"br1+": ` + digest, "non-loopback interface name"},
		{"loopback confirmation", "interface: lo", "lo: " + digest, "non-loopback interface name"},
		{"primary WAN overlap", selected + ", wan: br0", "br0: " + digest, "configured WAN"},
		{"additional WAN overlap", selected + ", additional_wans: [br1]", "br1: " + digest, "configured WAN"},
		{"empty digest", selected, `br1: ""`, "64 lowercase hex"},
		{"short digest", selected, "br1: " + digest[:63], "64 lowercase hex"},
		{"long digest", selected, "br1: " + digest + "a", "64 lowercase hex"},
		{"uppercase digest", selected, "br1: " + strings.ToUpper(digest), "64 lowercase hex"},
		{"non-hex digest", selected, "br1: " + digest[:63] + "g", "64 lowercase hex"},
		{"null digest", selected, "br1: null", "64 lowercase hex"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte("lan: {" + tc.lan + ", confirmed_lans: {" + tc.entry + "}}"))
			if tc.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "lan.confirmed_lans[", "want confirmation error mentioning %q", tc.want)
				require.ErrorContains(t, err, tc.want, "want confirmation error mentioning %q", tc.want)
			}
		})
	}
}
