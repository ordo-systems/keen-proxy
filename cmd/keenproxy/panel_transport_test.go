package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPanelTransport(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			cfg, root := panelTransportConfig(t, scheme == "https")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var logs strings.Builder
			log := slog.New(slog.NewTextHandler(&logs, nil))
			listening := make(chan struct{})
			stopped := make(chan struct{})
			var serveErr error
			go func() {
				defer close(stopped)
				serveErr = serveAPI(ctx, cfg.API, demo.New(cfg), nil, log, func(context.Context) { close(listening) })
			}()
			t.Cleanup(func() {
				cancel()
				select {
				case <-stopped:
					assert.NoError(t, serveErr, "panel server")
				case <-time.After(5 * time.Second):
					assert.Fail(t, "panel server did not stop")
				}
			})
			select {
			case <-listening:
			case <-stopped:
				require.FailNowf(t, "panel server stopped before listening", "%v", serveErr)
			case <-ctx.Done():
				require.FailNowf(t, "panel server did not start", "%v", ctx.Err())
			}
			_, host, ok := strings.Cut(logs.String(), "addr="+scheme+"://")
			require.True(t, ok, "startup did not announce %s: %s", scheme, logs.String())
			host = strings.TrimSpace(host)
			transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: root, MinVersion: tls.VersionTLS12}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
			resp, err := client.Get(scheme + "://" + host + "/api/session")
			require.NoError(t, err)
			defer resp.Body.Close()
			var session struct{ IP string }
			err = json.NewDecoder(resp.Body).Decode(&session)
			require.Equal(t, http.StatusOK, resp.StatusCode, "session route: IP %q, decode error %v", session.IP, err)
			require.NoError(t, err, "session route decode")
			require.Equal(t, "127.0.0.1", session.IP, "session route IP")
			require.Equal(t, scheme == "https", resp.TLS != nil, "%s connection TLS state: %v", scheme, resp.TLS)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+"/api/session", nil)
			require.NoError(t, err)
			req.Header.Set("X-Test-Padding", strings.Repeat("x", 64<<10))
			oversized, err := client.Do(req)
			require.NoError(t, err)
			oversized.Body.Close()
			require.Equal(t, http.StatusRequestHeaderFieldsTooLarge, oversized.StatusCode, "oversized request header")

			if scheme == "https" {
				plain, err := client.Get("http://" + host + "/api/session")
				if err == nil {
					plain.Body.Close()
					require.GreaterOrEqual(t, plain.StatusCode, 400, "TLS listener served a plaintext request")
				}
			}
		})
	}
}

func TestPanelTLSRejectsInvalidKeyPair(t *testing.T) {
	cfg, _ := panelTransportConfig(t, true)
	require.NoError(t, os.WriteFile(cfg.API.TLSKeyFile, []byte("not a private key"), 0o600))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	ready := false
	err := serveAPI(ctx, cfg.API, demo.New(cfg), nil, log, func(context.Context) {
		ready = true
		cancel()
	})
	require.ErrorContains(t, err, "panel TLS", "invalid TLS startup: ready %t, logs %q", ready, logs.String())
	require.False(t, ready, "invalid TLS startup: logs %q", logs.String())
	require.NotContains(t, logs.String(), "addr=", "invalid TLS startup")
}

func panelTransportConfig(t *testing.T, secure bool) (*model.Config, *x509.CertPool) {
	t.Helper()
	dir := t.TempDir()
	raw := fmt.Sprintf("api:\n  listen: 127.0.0.1:0\n  token_file: %q\n", filepath.Join(dir, "token"))
	var root *x509.CertPool
	if secure {
		certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
		root = writePanelTLSFiles(t, certFile, keyFile)
		raw += fmt.Sprintf("  tls_cert_file: %q\n  tls_key_file: %q\n", certFile, keyFile)
	}
	cfg, err := model.Parse([]byte(raw))
	require.NoError(t, err)
	return cfg, root
}

func writePanelTLSFiles(t *testing.T, certFile, keyFile string) *x509.CertPool {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	require.NoError(t, os.WriteFile(certFile, certificate, 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600))
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(certificate), "test certificate was not added to the trust pool")
	return roots
}
