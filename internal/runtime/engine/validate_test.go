package engine

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateSchemaWithoutStartingEngine(t *testing.T) {
	require.NoError(t, Validate(context.Background(), []byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"direct"}]}`)))
	for _, raw := range []string{`{`, `{"outbounds":[{"type":"unknown"}]}`, `{"outbounds":[{"type":"shadowsocks","server":"203.0.113.1","server_port":443,"method":"invalid-method","password":"example"}]}`} {
		require.Error(t, Validate(context.Background(), []byte(raw)), "accepted invalid schema: %s", raw)
	}
}
