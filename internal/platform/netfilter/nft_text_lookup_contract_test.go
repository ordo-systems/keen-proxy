package netfilter

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNFTTextOwnershipLookupContract(t *testing.T) {
	const command = "nft -a list table ip keenproxy"

	t.Run("flags before table comment", func(t *testing.T) {
		r := &nftTestRunner{out: map[string]string{
			command: "table ip keenproxy { # handle 42\n\n\tflags dormant\n\tcomment \"keenproxy-managed-v1\"\n}\n",
		}}
		f := &Firewall{Run: r}
		require.NoError(t, f.checkNFTTextOwnership(t.Context(), 42))
		require.Equal(t, []nftTestCall{{args: command}}, r.calls, "lookup calls")
	})

	t.Run("capture failure retains cause", func(t *testing.T) {
		cause := errors.New("table query did not finish")
		r := &nftTestRunner{errs: map[string]error{command: cause}}
		f := &Firewall{Run: r}
		err := f.checkNFTTextOwnership(t.Context(), 42)
		require.ErrorIs(t, err, cause)
		require.True(t, strings.HasPrefix(err.Error(), "inspect nft table ownership: "), "lookup error = %v", err)
		require.Equal(t, []nftTestCall{{args: command}}, r.calls, "lookup calls")
	})
}
