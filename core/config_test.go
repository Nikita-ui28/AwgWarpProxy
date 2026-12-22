package main

import (
	"strings"
	"testing"
)

const validConfig = `[Interface]
Address = 10.0.0.2/32
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Jc = 4
Jmin = 40
Jmax = 80
I1 = <b 0x160301>

[Peer]
PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Endpoint = 192.0.2.1:51820
AllowedIPs = 0.0.0.0/0, ::/0
`

func TestParseConfigKeepsAWGFieldsInUAPI(t *testing.T) {
	cfg, err := parseConfig(validConfig)
	if err != nil {
		t.Fatal(err)
	}
	uapi := cfg.uapi()
	for _, field := range []string{"jc=4", "jmin=40", "jmax=80", "i1=<b 0x160301>", "allowed_ip=0.0.0.0/0"} {
		if !strings.Contains(uapi, field) {
			t.Errorf("UAPI config missing %q:\n%s", field, uapi)
		}
	}
}

func TestParseConfigDefaultsDNSForTunnelResolution(t *testing.T) {
	cfg, err := parseConfig(validConfig)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.dns) != 1 || cfg.dns[0].String() != "1.1.1.1" {
		t.Fatalf("expected tunneled DNS fallback 1.1.1.1, got %v", cfg.dns)
	}
}

func TestParseConfigRejectsInvalidJunkRange(t *testing.T) {
	_, err := parseConfig(strings.Replace(validConfig, "Jmin = 40", "Jmin = 90", 1))
	if err == nil || !strings.Contains(err.Error(), "Jmin cannot exceed Jmax") {
		t.Fatalf("expected Jmin/Jmax validation error, got %v", err)
	}
}

func TestParseConfigRejectsUnknownFields(t *testing.T) {
	_, err := parseConfig(strings.Replace(validConfig, "Jc = 4", "Mystery = enabled", 1))
	if err == nil || !strings.Contains(err.Error(), "unsupported Interface key") {
		t.Fatalf("expected unsupported key error, got %v", err)
	}
}
