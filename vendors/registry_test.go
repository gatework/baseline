package vendors_test

import (
	"strings"
	"testing"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/secret"

	"github.com/gatework/baseline/vendors"
)

func TestMaskCommunityEvidence(t *testing.T) {
	t.Parallel()
	const marker = "fixture-credential"
	tests := []struct{ vendor, line string }{
		{"comware", `snmp-agent community read simple "two fixture-credential" acl 2000`},
		{"comware", `snmp-agent target-host trap address udp-domain 192.0.2.1 params securityname fixture-credential v2c`},
		{"ios", `snmp-server community "two fixture-credential" RO`},
		{"ios", `snmp-server host 192.0.2.1 fixture-credential`},
		{"nxos", `snmp-server host 192.0.2.1 traps version 2c fixture-credential`},
		{"hillstone", `snmp-server trap-host 192.0.2.1 version 2c community fixture-credential`},
		{"panos", `set shared log-settings snmptrap monitor version v2c server ops community fixture-credential`},
		{"alteon", `tcomm "two fixture-credential"`},
	}
	registry := vendors.New(nil)
	for _, tc := range tests {
		x, ok := registry.For(device.Device{Vendor: tc.vendor}, "")
		if !ok {
			t.Fatalf("missing vendor %s", tc.vendor)
		}
		got := x.Dialect().Mask(tc.line)
		if strings.Contains(got, marker) || !strings.Contains(got, secret.Mask) {
			t.Errorf("%s: credential is not fully masked", tc.vendor)
		}
	}
}
