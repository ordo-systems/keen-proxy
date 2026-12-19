package update

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadInstallMetadataRegression(t *testing.T) {
	for _, tt := range []struct {
		name, metadata string
		want           installState
	}{
		{
			name: "last_fields_win",
			metadata: "current v9.0.0\nvariant full\nprevious v8.0.0\nprevious_variant lite\n" +
				"current v2.5.0\nvariant lite\nprevious v2.4.0\nprevious_variant full\n",
			want: installState{Current: "v2.5.0", Variant: "lite", Previous: releaseIdentity{tag: "v2.4.0", variant: "full"}},
		},
		{
			name:     "absent_history_variant_inherits_current",
			metadata: "current v2.5.0\nvariant full\nprevious v2.4.0\n",
			want:     installState{Current: "v2.5.0", Variant: "full", Previous: releaseIdentity{tag: "v2.4.0", variant: "full"}},
		},
		{
			name:     "last_empty_history_variant_disables_history",
			metadata: "current v2.5.0\nvariant full\nprevious v2.4.0\nprevious_variant lite\nprevious_variant \n",
			want:     installState{Current: "v2.5.0", Variant: "full"},
		},
		{
			name:     "invalid_last_current_tag_discards_state",
			metadata: "current v2.5.0\nvariant full\nprevious v2.4.0\ncurrent v2.5.0-rc.1\n",
		},
		{
			name:     "invalid_last_current_variant_discards_state",
			metadata: "current v2.5.0\nvariant full\nprevious v2.4.0\nvariant  lite\n",
		},
		{
			name:     "invalid_history_tag_preserves_current",
			metadata: "current v2.5.0\nvariant lite\nprevious v2.04.0\nprevious_variant full\n",
			want:     installState{Current: "v2.5.0", Variant: "lite"},
		},
		{
			name:     "lines_without_space_are_ignored",
			metadata: "current v2.5.0\r\nvariant full\r\nvariant\tlite\r\ncurrent\r\n",
			want:     installState{Current: "v2.5.0", Variant: "full"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := readInstall(strings.NewReader(tt.metadata)); got != tt.want {
				t.Fatalf("install state = %+v, want %+v", got, tt.want)
			}
		})
	}

	t.Run("read_error_discards_state", func(t *testing.T) {
		r := io.MultiReader(
			strings.NewReader("current v2.5.0\nvariant full\nprevious v2.4.0\n"),
			iotest.ErrReader(errors.New("synthetic read error")),
		)
		if got := readInstall(r); got != (installState{}) {
			t.Fatalf("install state after read error = %+v, want empty state", got)
		}
	})

	t.Run("accepts_last_byte_without_reading_past_limit", func(t *testing.T) {
		const metadata = "current v2.5.0\nvariant lite\nprevious v2.4.0\nprevious_variant full"
		const trailing = "-ignored\nvariant unexpected\n"
		r := strings.NewReader(strings.Repeat("x", 512-len(metadata)-1) + "\n" + metadata + trailing)
		want := installState{Current: "v2.5.0", Variant: "lite", Previous: releaseIdentity{tag: "v2.4.0", variant: "full"}}
		if got := readInstall(r); got != want {
			t.Errorf("install state at read limit = %+v, want %+v", got, want)
		}
		if got := r.Len(); got != len(trailing) {
			t.Errorf("unread bytes = %d, want %d", got, len(trailing))
		}
	})
}
