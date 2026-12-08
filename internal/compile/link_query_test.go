package compile

import (
	"errors"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/links"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// A saved link with a malformed query must never become a partial outbound.
func TestMalformedLinkQueryIsNotActivated(t *testing.T) {
	cfg, err := model.Parse([]byte("connections: [{id: saved, type: link, link: 'vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&type=ws&path=/a;b'}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = connectionGraph(cfg, false)
	var linkQuery *LinkQueryError
	if !errors.As(err, &linkQuery) || linkQuery.Connection != "saved" || !errors.Is(err, links.ErrMalformedQuery) {
		t.Fatalf("expected LinkQueryError for the saved connection, got %v", err)
	}
	if strings.Contains(err.Error(), "a;b") {
		t.Errorf("error exposes the rejected query pair: %v", err)
	}

	cfg.Connections[0].Disabled = true
	out, err := connectionGraph(cfg, false)
	if err != nil {
		t.Fatalf("a disabled connection must not be compiled: %v", err)
	}
	for _, o := range out.outbounds {
		if o["tag"] == "saved" {
			t.Fatal("disabled connection produced an outbound")
		}
	}
}
