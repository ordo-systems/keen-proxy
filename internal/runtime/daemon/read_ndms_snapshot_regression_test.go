package daemon

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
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
			assert.Failf(t, "unexpected request", "request %d: %s %s", i+1, req.Method, req.URL)
			return nil, errors.New("unexpected synthetic request")
		}
		assert.Equal(t, http.MethodGet, req.Method, "request %d method", i+1)
		assert.Equal(t, urls[i], req.URL.String(), "request %d url", i+1)
		assert.Nil(t, req.Body, "request %d body", i+1)
		assert.Empty(t, req.Header, "request %d headers", i+1)
		deadline, ok := req.Context().Deadline()
		if i == 0 {
			budget = deadline
			assert.True(t, ok && !deadline.Before(start.Add(2*time.Second)) && !deadline.After(time.Now().Add(2*time.Second)),
				"catalog request did not receive the two-second snapshot budget")
		} else {
			assert.True(t, ok && deadline.Equal(budget), "hotspot request did not share the catalog deadline")
			assert.Equal(t, 1, bodies[i-1].closes, "catalog response closes before hotspot request")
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
	assert.Equal(t, wantReason, reason)
	assert.Equal(t, want, got)
	assert.Len(t, contexts, len(replies))
	for i, reqCtx := range contexts {
		assert.Equal(t, context.Canceled, reqCtx.Err(), "request %d context after return", i+1)
	}
	for i, body := range bodies {
		assert.Equal(t, 1, body.closes, "response %d closes", i+1)
		if replies[i].status != 200 {
			assert.Zero(t, body.reads, "non-OK response %d reads", i+1)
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
			assert.Equal(t, context.Canceled, reqCtx.Err(), "hotspot read context")
			return copy(p, `{"host":[]}`), context.Canceled
		}},
	}, ndmsSnapshot{}, "read")
}
