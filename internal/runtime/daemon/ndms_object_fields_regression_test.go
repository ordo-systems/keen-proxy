package daemon

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestNDMSObjectFieldsAndAcceptance(t *testing.T) {
	for _, tt := range []struct {
		name   string
		body   string
		fields map[string]json.RawMessage
		ok     bool
	}{
		{
			name: "single object preserves raw fields and decoded keys",
			body: " \n" + `{"Name":"\u0041","\u006eame":{"n": 1.20e+03},"items":[1, null],"nothing":null,"":false}` + "\t",
			fields: map[string]json.RawMessage{
				"Name":    json.RawMessage(`"\u0041"`),
				"name":    json.RawMessage(`{"n": 1.20e+03}`),
				"items":   json.RawMessage(`[1, null]`),
				"nothing": json.RawMessage(`null`),
				"":        json.RawMessage(`false`),
			},
			ok: true,
		},
		{name: "empty object", body: `{}`, fields: map[string]json.RawMessage{}, ok: true},
		{
			name: "second JSON value",
			body: `{"label":"first","value":[1, 2]} {"label":"second"}`,
			fields: map[string]json.RawMessage{
				"label": json.RawMessage(`"first"`),
				"value": json.RawMessage(`[1, 2]`),
			},
		},
		{
			name:   "trailing invalid token",
			body:   `{"count":3} tail`,
			fields: map[string]json.RawMessage{"count": json.RawMessage(`3`)},
		},
		{name: "non-object", body: `[]`},
		{name: "missing value", body: `{"item":`},
		{name: "missing closing brace", body: `{"item":1`},
		{name: "mismatched closing delimiter", body: `{]`},
		{name: "duplicate decoded key after null", body: `{"item":null,"\u0069tem":false}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fields, ok := ndmsObject([]byte(tt.body))
			if ok != tt.ok {
				t.Errorf("accepted = %t, want %t", ok, tt.ok)
			}
			if !reflect.DeepEqual(fields, tt.fields) {
				t.Errorf("fields = %q, want %q", fields, tt.fields)
			}
		})
	}
}
