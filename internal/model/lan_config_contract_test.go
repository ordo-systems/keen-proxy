package model

import (
	"reflect"
	"strings"
	"testing"
)

func TestLANConfigContract(t *testing.T) {
	t.Run("default ingress and literal YAML names survive a round trip", func(t *testing.T) {
		digest := strings.Repeat("12ab", 16)
		cfg, err := Parse([]byte(`
lan:
  wan: " eth+ "
  confirmed_lans:
    &guest "007": ` + digest + `
  additional_interfaces: [*guest, Lab1]
  additional_wans: [wan9, wan1]
  strict_ingress: true
`))
		if err != nil {
			t.Fatal(err)
		}
		want := LAN{
			Interface:            "br0",
			WAN:                  " eth+ ",
			AdditionalInterfaces: []string{"007", "Lab1"},
			AdditionalWANs:       []string{"wan9", "wan1"},
			ConfirmedLANs:        map[string]string{"007": digest},
			StrictIngress:        true,
		}
		if !reflect.DeepEqual(cfg.LAN, want) {
			t.Fatalf("parsed LAN = %+v, want %+v", cfg.LAN, want)
		}
		saved, err := cfg.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		reloaded, err := Parse(saved)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(reloaded.LAN, want) {
			t.Errorf("reloaded LAN = %+v, want %+v", reloaded.LAN, want)
		}
	})

	t.Run("numeric alias in a list is rejected before validation", func(t *testing.T) {
		_, err := Parse([]byte(`
schema_version: 2
lan:
  wan: &legacy 123
  additional_wans: [wan9, *legacy]
`))
		const want = "parse configuration: lan.additional_wans[1]: expected an interface name string"
		if err == nil || err.Error() != want {
			t.Errorf("Parse() = %v, want %q", err, want)
		}
	})

	t.Run("default ingress participates in ordered validation", func(t *testing.T) {
		_, err := Parse([]byte(`
schema_version: 2
lan:
  additional_wans: [br0, br0]
  additional_interfaces: [br0]
  confirmed_lans: {br0: invalid}
dns: {listen: "127.0.0.1:5354"}
`))
		assertGroupLANValidation(t, err, `
  schema_version: version 1 is supported, got 2
  lan.additional_wans[1]: duplicate interface "br0"
  lan.interface: cannot use loopback or the configured WAN interface
  lan.additional_interfaces[0]: cannot use loopback or the configured WAN interface
  lan.additional_interfaces[0]: duplicate interface "br0"
  lan.confirmed_lans["br0"]: cannot confirm a configured WAN interface
  lan.confirmed_lans["br0"]: expected a SHA-256 digest of 64 lowercase hex characters
  dns.listen: multiple LAN interfaces require the IPv4 wildcard address (0.0.0.0)`)
	})
}
