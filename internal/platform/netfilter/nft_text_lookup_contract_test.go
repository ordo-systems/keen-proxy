package netfilter

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestNFTTextOwnershipLookupContract(t *testing.T) {
	const command = "nft -a list table ip keenproxy"

	t.Run("flags before table comment", func(t *testing.T) {
		r := &nftTestRunner{out: map[string]string{
			command: "table ip keenproxy { # handle 42\n\n\tflags dormant\n\tcomment \"keenproxy-managed-v1\"\n}\n",
		}}
		f := &Firewall{Run: r}
		if err := f.checkNFTTextOwnership(t.Context(), 42); err != nil {
			t.Fatalf("owned table lookup = %v; want success", err)
		}
		if want := []nftTestCall{{args: command}}; !slices.Equal(r.calls, want) {
			t.Fatalf("lookup calls = %v; want %v", r.calls, want)
		}
	})

	t.Run("capture failure retains cause", func(t *testing.T) {
		cause := errors.New("table query did not finish")
		r := &nftTestRunner{errs: map[string]error{command: cause}}
		f := &Firewall{Run: r}
		err := f.checkNFTTextOwnership(t.Context(), 42)
		if !errors.Is(err, cause) || !strings.HasPrefix(err.Error(), "inspect nft table ownership: ") {
			t.Fatalf("lookup error = %v; want ownership diagnostic wrapping %v", err, cause)
		}
		if want := []nftTestCall{{args: command}}; !slices.Equal(r.calls, want) {
			t.Fatalf("lookup calls = %v; want %v", r.calls, want)
		}
	})
}
