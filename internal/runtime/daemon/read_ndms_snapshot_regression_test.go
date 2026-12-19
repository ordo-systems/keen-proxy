package daemon

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

type ndmsSnapshotReply struct {
	status int
	json   string
	read   func(context.Context, []byte) (int, error)
}

// Script only the transport; the reader still makes and validates both RCI requests.
func checkNDMSSnapshot(t *testing.T, ctx context.Context, replies []ndmsSnapshotReply, want ndmsSnapshot, wantReason string) {
	t.Helper()
	const base = "http://snapshot.invalid"
	urls := []string{base + "/rci/show/ip/policy", base + "/rci/show/rc/ip/hotspot"}
	var bodies []*ndmsFixtureBody
	var contexts []context.Context
	var budget time.Time
	start := time.Now()
	client := &http.Client{Transport: ndmsFixtureTransport(func(req *http.Request) (*http.Response, error) {
		i := len(contexts)
		contexts = append(contexts, req.Context())
		if i >= len(replies) {
			t.Errorf("unexpected request %d: %s %s", i+1, req.Method, req.URL)
			return nil, errors.New("unexpected synthetic request")
		}
		if req.Method != "GET" || req.URL.String() != urls[i] || req.Body != nil || len(req.Header) != 0 {
			t.Errorf("request %d = %s %s, body present: %t, headers: %v", i+1, req.Method, req.URL, req.Body != nil, req.Header)
		}
		deadline, ok := req.Context().Deadline()
		if i == 0 {
			budget = deadline
			if !ok || deadline.Before(start.Add(2*time.Second)) || deadline.After(time.Now().Add(2*time.Second)) {
				t.Error("catalog request did not receive the two-second snapshot budget")
			}
		} else {
			if !ok || !deadline.Equal(budget) {
				t.Error("hotspot request did not share the catalog deadline")
			}
			if bodies[i-1].closes != 1 {
				t.Errorf("catalog response closed %d times before hotspot request, want 1", bodies[i-1].closes)
			}
		}

		reply := replies[i]
		body := &ndmsFixtureBody{reader: strings.NewReader(reply.json), closeErr: errors.New("synthetic close detail")}
		if reply.read != nil {
			body.reader = ndmsFixtureReadFunc(func(p []byte) (int, error) { return reply.read(req.Context(), p) })
		}
		bodies = append(bodies, body)
		return &http.Response{StatusCode: reply.status, ContentLength: -1, Body: body}, nil
	})}

	got, reason := readNDMSSnapshot(ctx, client, base)
	if reason != wantReason || !reflect.DeepEqual(got, want) {
		t.Errorf("snapshot = %#v, reason = %q; want %#v, reason %q", got, reason, want, wantReason)
	}
	if len(contexts) != len(replies) {
		t.Errorf("made %d requests, want %d", len(contexts), len(replies))
	}
	for i, reqCtx := range contexts {
		if reqCtx.Err() != context.Canceled {
			t.Errorf("request %d context after return = %v, want canceled", i+1, reqCtx.Err())
		}
	}
	for i, body := range bodies {
		if body.closes != 1 {
			t.Errorf("response %d closed %d times, want 1", i+1, body.closes)
		}
		if replies[i].status != 200 && body.reads != 0 {
			t.Errorf("non-OK response %d read %d times, want zero", i+1, body.reads)
		}
	}
}

func TestReadNDMSSnapshotRegressionSuccess(t *testing.T) {
	t.Run("empty but present", func(t *testing.T) {
		checkNDMSSnapshot(t, context.Background(), []ndmsSnapshotReply{
			{status: 200, json: `{}`}, {status: 200, json: `{"host":[]}`},
		}, ndmsSnapshot{policies: []NDMSPolicy{}, hosts: map[string]string{}}, "")
	})
	t.Run("sorted policies, verbatim names, normalized hosts", func(t *testing.T) {
		checkNDMSSnapshot(t, context.Background(), []ndmsSnapshotReply{
			{status: 200, json: `{"z":{"description":" \t"},"a":{"description":"  Selected  ","mark":1},"m":{}," x ":{}}`},
			{status: 200, json: `{"host":[{"mac":"02-00-00-00-00-AA","policy":"a"},{"mac":"0200.0000.00bb"},{"mac":"02:00:00:00:00:CC","policy":" x "}]}`},
		}, ndmsSnapshot{
			policies: []NDMSPolicy{
				{ID: " x ", Name: " x "}, {ID: "a", Name: "  Selected  "}, {ID: "m", Name: "m"}, {ID: "z", Name: "z"},
			},
			hosts: map[string]string{"02:00:00:00:00:aa": "a", "02:00:00:00:00:bb": "", "02:00:00:00:00:cc": " x "},
		}, "")
	})
}

func TestReadNDMSSnapshotRegressionFailures(t *testing.T) {
	const catalog = `{"a":{"description":"Selected"}}`
	for _, tt := range []struct {
		name, reason string
		catalog      ndmsSnapshotReply
		hotspot      ndmsSnapshotReply
	}{
		{name: "catalog access", reason: "access", catalog: ndmsSnapshotReply{status: 401, json: `{"private":"catalog detail"}`}},
		{name: "catalog api envelope", reason: "api", catalog: ndmsSnapshotReply{status: 200, json: `{"status":[{"status":"error","message":"catalog detail"}]}`}},
		{name: "catalog row", reason: "format", catalog: ndmsSnapshotReply{status: 200, json: `{"a":null}`}},
		{name: "blank catalog id", reason: "format", catalog: ndmsSnapshotReply{status: 200, json: `{" \t":{}}`}},
		{name: "description type", reason: "format", catalog: ndmsSnapshotReply{status: 200, json: `{"a":{"description":false}}`}},
		{name: "hotspot upstream failure", reason: "read", hotspot: ndmsSnapshotReply{status: 503, json: `{"private":"hotspot detail"}`}},
		{name: "hotspot absent", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{}`}},
		{name: "hotspot null", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":null}`}},
		{name: "host row", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[[]]}`}},
		{name: "mac type", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[{"mac":false}]}`}},
		{name: "mac length", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[{"mac":"02:00:00:00:00:00:00:01"}]}`}},
		{name: "normalized mac collision including default", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[{"mac":"02-00-00-00-00-01"},{"mac":"02:00:00:00:00:01","policy":"a"}]}`}},
		{name: "policy type", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[{"mac":"02:00:00:00:00:01","policy":null}]}`}},
		{name: "explicit empty policy", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[{"mac":"02:00:00:00:00:01","policy":""}]}`}},
		{name: "unknown policy after known host", reason: "format", hotspot: ndmsSnapshotReply{status: 200, json: `{"host":[{"mac":"02:00:00:00:00:01","policy":"a"},{"mac":"02:00:00:00:00:02","policy":"other"}]}`}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			replies := []ndmsSnapshotReply{tt.catalog}
			if tt.hotspot.status != 0 {
				replies = []ndmsSnapshotReply{{status: 200, json: catalog}, tt.hotspot}
			}
			checkNDMSSnapshot(t, context.Background(), replies, ndmsSnapshot{}, tt.reason)
		})
	}
}

func TestReadNDMSSnapshotRegressionCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	checkNDMSSnapshot(t, ctx, []ndmsSnapshotReply{
		{status: 200, json: `{"a":{}}`},
		{status: 200, read: func(reqCtx context.Context, p []byte) (int, error) {
			cancel()
			if reqCtx.Err() != context.Canceled {
				t.Errorf("hotspot read context = %v, want caller cancellation", reqCtx.Err())
			}
			return copy(p, `{"host":[]}`), context.Canceled
		}},
	}, ndmsSnapshot{}, "read")
}
