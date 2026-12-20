package netfilter

import (
	"context"
	"testing"
)

func TestTProxyReadinessWithoutTool(t *testing.T) {
	for _, tt := range []struct {
		name     string
		firewall *Firewall
	}{
		{"nil receiver", nil},
		{"no iptables tool", &Firewall{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			want := TProxyReadiness{State: "unknown", Reason: "probe_failed"}
			if got := tt.firewall.TProxyReadiness(context.Background()); got != want {
				t.Fatalf("TPROXY readiness = %+v, want %+v", got, want)
			}
		})
	}
}
