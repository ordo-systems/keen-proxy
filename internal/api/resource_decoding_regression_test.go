package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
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
			if got != tt.want || !errors.Is(err, tt.err) {
				t.Fatalf("entry = %+v, error = %v; want %+v, %v", got, err, tt.want, tt.err)
			}
			if tt.err == nil {
				next, err := dec.Token()
				if next != true || err != nil {
					t.Fatalf("next token = %v, %v; want true", next, err)
				}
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
		if got != tt.want || !errors.As(err, &syntax) {
			t.Errorf("%s: entry = %+v, error = %v; want %+v and syntax error", tt.input, got, err, tt.want)
		}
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
			if !reflect.DeepEqual(got, tt.want) || !errors.Is(err, tt.err) {
				t.Fatalf("list = %+v, error = %v; want %+v, %v", got, err, tt.want, tt.err)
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
			if !errors.As(err, &syntax) {
				t.Errorf("%s: error = %v; want syntax error", input, err)
			}
		}
	})
	t.Run("does not drain invalid input", func(t *testing.T) {
		// If invalid-field handling spills into the next read, this underlying
		// error replaces the diagnostic without requiring another JSON value.
		unread := errors.New("unread input")
		bad := io.MultiReader(strings.NewReader(`{"entries":[],"name":"","name":`), iotest.ErrReader(unread))
		_, err := readResourceList(bad)
		if !errors.Is(err, errInvalidResourceList) {
			t.Fatalf("duplicate name error = %v; want invalid list before reading the value", err)
		}
		valid := io.MultiReader(strings.NewReader(empty+" "), iotest.ErrReader(unread))
		_, err = readResourceList(valid)
		if !errors.Is(err, unread) {
			t.Fatalf("trailing read error = %v; want %v", err, unread)
		}
	})
	t.Run("trailing whitespace counts toward the byte limit", func(t *testing.T) {
		const payload = empty + "  \n"
		for _, limit := range []int{len(payload), len(payload) - 1} {
			r := http.MaxBytesReader(httptest.NewRecorder(), io.NopCloser(strings.NewReader(payload)), int64(limit))
			_, err := readResourceList(r)
			closeErr := r.Close()
			var tooLarge *http.MaxBytesError
			if closeErr != nil || limit == len(payload) && err != nil ||
				limit < len(payload) && (!errors.As(err, &tooLarge) || tooLarge.Limit != int64(limit)) {
				t.Errorf("limit %d: read error = %v, close error = %v", limit, err, closeErr)
			}
		}
	})
	t.Run("entry cap precedes validation of the next entry", func(t *testing.T) {
		const max = 20_000
		prefix := `{"entries":[` + strings.Repeat(firstJSON+",", max-1) + firstJSON
		got, err := readResourceList(strings.NewReader(prefix + `]}`))
		if err != nil || len(got.Entries) != max || got.Entries[0] != first || got.Entries[max-1] != first {
			t.Fatalf("exact cap: entries = %d, error = %v", len(got.Entries), err)
		}
		got, err = readResourceList(strings.NewReader(prefix + `,{}],"target":?}`))
		if !errors.Is(err, errResourceEntryLimit) || len(got.Entries) != max {
			t.Fatalf("above cap: entries = %d, error = %v; want entry limit before bad entry", len(got.Entries), err)
		}
	})
}
