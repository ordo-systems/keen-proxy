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
					if serveErr != nil {
						t.Errorf("panel server: %v", serveErr)
					}
				case <-time.After(5 * time.Second):
					t.Error("panel server did not stop")
				}
			})
			select {
			case <-listening:
			case <-stopped:
				t.Fatal("panel server stopped before listening", serveErr)
			case <-ctx.Done():
				t.Fatal("panel server did not start", ctx.Err())
			}
			_, host, ok := strings.Cut(logs.String(), "addr="+scheme+"://")
			if !ok {
				t.Fatalf("startup did not announce %s: %s", scheme, logs.String())
			}
			host = strings.TrimSpace(host)
			transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: root, MinVersion: tls.VersionTLS12}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
			resp, err := client.Get(scheme + "://" + host + "/api/session")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var session struct{ IP string }
			if err := json.NewDecoder(resp.Body).Decode(&session); resp.StatusCode != http.StatusOK || err != nil || session.IP != "127.0.0.1" {
				t.Fatalf("session route: HTTP %d, IP %q, decode error %v", resp.StatusCode, session.IP, err)
			}
			if (resp.TLS != nil) != (scheme == "https") {
				t.Fatalf("%s connection TLS state: %v", scheme, resp.TLS)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+"/api/session", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Test-Padding", strings.Repeat("x", 64<<10))
			oversized, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			oversized.Body.Close()
			if oversized.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
				t.Fatalf("oversized request header: HTTP %d", oversized.StatusCode)
			}

			if scheme == "https" {
				plain, err := client.Get("http://" + host + "/api/session")
				if err == nil {
					plain.Body.Close()
					if plain.StatusCode < 400 {
						t.Fatalf("TLS listener served a plaintext request: HTTP %d", plain.StatusCode)
					}
				}
			}
		})
	}
}

func TestPanelTLSRejectsInvalidKeyPair(t *testing.T) {
	cfg, _ := panelTransportConfig(t, true)
	if err := os.WriteFile(cfg.API.TLSKeyFile, []byte("not a private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	ready := false
	err := serveAPI(ctx, cfg.API, demo.New(cfg), nil, log, func(context.Context) {
		ready = true
		cancel()
	})
	if err == nil || !strings.Contains(err.Error(), "panel TLS") || ready || strings.Contains(logs.String(), "addr=") {
		t.Fatalf("invalid TLS startup: error %v, ready %t, logs %q", err, ready, logs.String())
	}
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
	if err != nil {
		t.Fatal(err)
	}
	return cfg, root
}

func writePanelTLSFiles(t *testing.T, certFile, keyFile string) *x509.CertPool {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certFile, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certificate) {
		t.Fatal("test certificate was not added to the trust pool")
	}
	return roots
}
