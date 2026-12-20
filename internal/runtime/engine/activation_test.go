package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

// Exercise dependency dispatch and stream forwarding, not only schema decoding.
func TestDisabledRawDetourFollowsFallbackOrBlocks(t *testing.T) {
	for _, fallback := range []string{"reserve", ""} {
		t.Run("fallback="+fallback, func(t *testing.T) {
			connected := make(chan string, 1)
			var tunnels sync.WaitGroup
			// SOCKS is supported by both registries; HTTP outbounds are full-only.
			proxy, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = proxy.Close(); tunnels.Wait() })
			tunnels.Add(1)
			go func() {
				defer tunnels.Done()
				conn, err := proxy.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					return
				}
				var greeting [9]byte
				if _, err := io.ReadFull(conn, greeting[:]); err != nil || greeting[0] != 4 || greeting[1] != 1 || greeting[8] != 0 {
					return
				}
				select {
				case connected <- net.JoinHostPort(net.IP(greeting[4:8]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(greeting[2:4])))):
				default:
					return
				}
				if _, err := conn.Write([]byte{0, 90, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				request, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				defer request.Body.Close()
				if request.Method != http.MethodGet {
					return
				}
				const body = "synthetic reserve stream"
				response := http.Response{
					StatusCode: http.StatusOK, ProtoMajor: 1, ProtoMinor: 1,
					ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body)),
				}
				_ = response.Write(conn)
			}()
			cfg := &model.Config{Connections: []model.Connection{
				{ID: "primary", Type: model.ConnLink, Link: "socks5://203.0.113.1:1080", Disabled: true, Fallback: fallback},
				{ID: "dependent", Type: model.ConnSingBox, Outbound: map[string]any{
					"type": "socks", "version": "4", "server": "127.0.0.1", "server_port": proxy.Addr().(*net.TCPAddr).Port, "detour": "primary",
				}},
				{ID: "reserve", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct"}},
			}}
			cfg.Defaults()
			plan, err := compile.Compile(compile.Input{Config: cfg})
			require.NoError(t, err)
			var runtime struct {
				Log struct {
					Disabled bool `json:"disabled"`
				} `json:"log"`
				Outbounds json.RawMessage `json:"outbounds"`
			}
			require.NoError(t, json.Unmarshal(plan.SingBox, &runtime))
			runtime.Log.Disabled = true
			raw, err := json.Marshal(runtime)
			require.NoError(t, err)
			var core Engine
			t.Cleanup(func() { _ = core.Close() })
			_, err = core.Apply(raw)
			require.NoError(t, err)
			outbound, base, ok := core.Outbound("dependent")
			require.True(t, ok, "dependent outbound missing")
			ctx, cancel := context.WithTimeout(base, 5*time.Second)
			t.Cleanup(cancel)
			conn, err := outbound.DialContext(ctx, "tcp", M.ParseSocksaddr("198.51.100.123:443"))
			if fallback == "" {
				if err == nil {
					_ = conn.Close()
				}
				require.Error(t, err, "disabled detour without a reserve allowed traffic")
				select {
				case host := <-connected:
					require.FailNowf(t, "blocked detour reached proxy", "host: %s", host)
				default:
				}
				return
			}
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
			_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
			require.NoError(t, err)
			response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
			require.NoError(t, err)
			t.Cleanup(func() { _ = response.Body.Close() })
			body, err := io.ReadAll(response.Body)
			require.NoError(t, err, "reserve response")
			require.Equal(t, http.StatusOK, response.StatusCode, "reserve response body=%q", body)
			require.Equal(t, "synthetic reserve stream", string(body))
			select {
			case got := <-connected:
				require.Equal(t, "198.51.100.123:443", got, "detour destination")
			default:
				require.FailNow(t, "reserve stream bypassed the configured proxy")
			}
			require.Equal(t, "primary", cfg.Connections[1].Outbound["detour"], "compilation rewrote the saved raw profile")
			require.Nil(t, cfg.Connections[1].Outbound["tag"], "compilation rewrote the saved raw profile")
		})
	}
}
