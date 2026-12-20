package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadResourceEntryRegression(t *testing.T) {
	const entry = `{"type":"domain_suffix","value":"first.example"}`
	first := resourceexchange.Entry{Type: "domain_suffix", Value: "first.example"}
	for _, tt := range []struct {
		name, input string
		want        resourceexchange.Entry
		err         error
	}{
		{"absent disabled", entry, first, nil},
		{"fields out of order", `{"disabled":true,"value":"192.0.2.1","type":"ip_cidr"}`, resourceexchange.Entry{Type: "ip_cidr", Value: "192.0.2.1", Disabled: true}, nil},
		{"present zero values", `{"value":"","type":"","disabled":false}`, resourceexchange.Entry{}, nil},
		{"no token", "", resourceexchange.Entry{}, io.EOF},
		{"not an object", `[]`, resourceexchange.Entry{}, errInvalidResourceList},
		{"missing type", `{"value":"first.example"}`, resourceexchange.Entry{Value: "first.example"}, errInvalidResourceList},
		{"missing value", `{"type":"domain_suffix"}`, resourceexchange.Entry{Type: "domain_suffix"}, errInvalidResourceList},
		{"wrong case", `{"Type":"domain_suffix","value":"first.example"}`, resourceexchange.Entry{}, errInvalidResourceList},
		{"unknown key", `{"extra":?}`, resourceexchange.Entry{}, errInvalidResourceList},
		{"duplicate type", `{"type":"domain_suffix","type":?}`, resourceexchange.Entry{Type: "domain_suffix"}, errInvalidResourceList},
		{"duplicate empty value", `{"value":"","value":"first.example","type":"domain_suffix"}`, resourceexchange.Entry{}, errInvalidResourceList},
		{"duplicate false disabled", `{"disabled":false,"type":"domain_suffix","value":"first.example","disabled":true}`, first, errInvalidResourceList},
		{"null type", `{"type":null,"value":"first.example"}`, resourceexchange.Entry{}, errInvalidResourceList},
		{"numeric value", `{"type":"domain_suffix","value":12}`, resourceexchange.Entry{Type: "domain_suffix"}, errInvalidResourceList},
		{"string disabled", `{"type":"domain_suffix","value":"first.example","disabled":"false"}`, first, errInvalidResourceList},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := tt.input
			if tt.err == nil {
				input += ` true`
			}
			dec := json.NewDecoder(strings.NewReader(input))
			got, err := readResourceEntry(dec)
			require.Equal(t, tt.want, got)
			if tt.err == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.err)
			}
			if tt.err == nil {
				next, err := dec.Token()
				require.NoError(t, err)
				require.Equal(t, true, next)
			}
		})
	}

	for _, tt := range []struct {
		input string
		want  resourceexchange.Entry
	}{
		{`{"type":"domain_suffix"`, resourceexchange.Entry{Type: "domain_suffix"}},
		{strings.TrimSuffix(entry, "}"), first},
		{`{"type":"domain_suffix" "value":"first.example"}`, resourceexchange.Entry{Type: "domain_suffix"}},
		{`{"type":"domain_suffix","value":?}`, resourceexchange.Entry{Type: "domain_suffix"}},
	} {
		dec := json.NewDecoder(strings.NewReader(tt.input))
		got, err := readResourceEntry(dec)
		var syntax *json.SyntaxError
		assert.Equal(t, tt.want, got, "%s", tt.input)
		assert.ErrorAs(t, err, &syntax, "%s", tt.input)
	}
}

func TestReadResourceListRegression(t *testing.T) {
	const empty = `{"entries":[]}`
	const firstJSON = `{"type":"domain_suffix","value":"first.example"}`
	const secondJSON = `{"disabled":true,"value":"192.0.2.1","type":"ip_cidr"}`
	first := resourceexchange.Entry{Type: "domain_suffix", Value: "first.example"}
	ordered := []resourceexchange.Entry{first, {Type: "ip_cidr", Value: "192.0.2.1", Disabled: true}, first}
	for _, tt := range []struct {
		name, input string
		want        resourceexchange.List
		err         error
	}{
		{"name after entries", `{"entries":[` + firstJSON + `,` + secondJSON + `,` + firstJSON + `],"name":"Sample"}` + "\t\r\n ", resourceexchange.List{Name: "Sample", Entries: ordered}, nil},
		{"name before entries", `{"name":"Sample","entries":[]}`, resourceexchange.List{Name: "Sample"}, nil},
		{"optional name", empty, resourceexchange.List{}, nil},
		{"no token", "", resourceexchange.List{}, io.EOF},
		{"root not an object", `null`, resourceexchange.List{}, errInvalidResourceList},
		{"missing entries", `{"name":"Sample"}`, resourceexchange.List{Name: "Sample"}, errInvalidResourceList},
		{"wrong case", `{"Entries":[]}`, resourceexchange.List{}, errInvalidResourceList},
		{"unknown field before value", `{"entries":[],"target":?}`, resourceexchange.List{}, errInvalidResourceList},
		{"duplicate empty name", `{"name":"","name":"Sample","entries":[]}`, resourceexchange.List{}, errInvalidResourceList},
		{"duplicate empty entries", `{"entries":[],"entries":?}`, resourceexchange.List{}, errInvalidResourceList},
		{"null name", `{"entries":[` + firstJSON + `],"name":null}`, resourceexchange.List{Entries: []resourceexchange.Entry{first}}, errInvalidResourceList},
		{"null entries", `{"name":"Sample","entries":null}`, resourceexchange.List{Name: "Sample"}, errInvalidResourceList},
		{"partial list on bad entry", `{"entries":[` + firstJSON + `,{}],"name":"Sample"}`, resourceexchange.List{Entries: []resourceexchange.Entry{first}}, errInvalidResourceList},
		{"second JSON value", `{"name":"Sample","entries":[]} true`, resourceexchange.List{Name: "Sample"}, errInvalidResourceList},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readResourceList(strings.NewReader(tt.input))
			require.Equal(t, tt.want, got)
			if tt.err == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.err)
			}
		})
	}

	t.Run("syntax errors keep their kind", func(t *testing.T) {
		for _, input := range []string{
			`{"entries":[]`,
			`{"entries":[] "name":"Sample"}`,
			empty + ` ?`,
		} {
			_, err := readResourceList(strings.NewReader(input))
			var syntax *json.SyntaxError
			assert.ErrorAs(t, err, &syntax, "%s", input)
		}
	})
	t.Run("does not drain invalid input", func(t *testing.T) {
		// If invalid-field handling spills into the next read, this underlying
		// error replaces the diagnostic without requiring another JSON value.
		unread := errors.New("unread input")
		bad := io.MultiReader(strings.NewReader(`{"entries":[],"name":"","name":`), iotest.ErrReader(unread))
		_, err := readResourceList(bad)
		require.ErrorIs(t, err, errInvalidResourceList, "want invalid list before reading the value")
		valid := io.MultiReader(strings.NewReader(empty+" "), iotest.ErrReader(unread))
		_, err = readResourceList(valid)
		require.ErrorIs(t, err, unread)
	})
	t.Run("trailing whitespace counts toward the byte limit", func(t *testing.T) {
		const payload = empty + "  \n"
		for _, limit := range []int{len(payload), len(payload) - 1} {
			r := http.MaxBytesReader(httptest.NewRecorder(), io.NopCloser(strings.NewReader(payload)), int64(limit))
			_, err := readResourceList(r)
			closeErr := r.Close()
			assert.NoError(t, closeErr, "limit %d", limit)
			if limit == len(payload) {
				assert.NoError(t, err, "limit %d", limit)
			} else {
				var tooLarge *http.MaxBytesError
				if assert.ErrorAs(t, err, &tooLarge, "limit %d", limit) {
					assert.Equal(t, int64(limit), tooLarge.Limit, "limit %d", limit)
				}
			}
		}
	})
	t.Run("entry cap precedes validation of the next entry", func(t *testing.T) {
		const max = 20_000
		prefix := `{"entries":[` + strings.Repeat(firstJSON+",", max-1) + firstJSON
		got, err := readResourceList(strings.NewReader(prefix + `]}`))
		require.NoError(t, err, "exact cap")
		require.Len(t, got.Entries, max, "exact cap")
		require.Equal(t, first, got.Entries[0], "exact cap")
		require.Equal(t, first, got.Entries[max-1], "exact cap")
		got, err = readResourceList(strings.NewReader(prefix + `,{}],"target":?}`))
		require.ErrorIs(t, err, errResourceEntryLimit, "above cap: want entry limit before bad entry")
		require.Len(t, got.Entries, max, "above cap")
	})
}
