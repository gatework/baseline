package vendors_test

import (
	"os"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline/vendors"
)

func TestValidateAliases(t *testing.T) {
	t.Parallel()
	for _, aliases := range []map[string]string{
		{"SW": "ios", "sw": "nxos"}, {"SW": "ios", "sw": "ios"},
		{"edge": "unknown"}, {"": "ios"}, {" padded": "ios"},
	} {
		if err := vendors.ValidateAliases(aliases); err == nil {
			t.Errorf("accepted invalid aliases %v", aliases)
		}
	}
	aliases := map[string]string{"H3C": "ios", "leaf": "nxos"}
	if err := vendors.ValidateAliases(aliases); err != nil {
		t.Fatal(err)
	}
	if x, ok := vendors.New(aliases).For(device.Device{Vendor: "h3c"}, ""); !ok || x.Vendor() != "ios" {
		t.Fatal("explicit alias did not override built-in")
	}
}

func TestBackupCredentialsAreMasked(t *testing.T) {
	t.Parallel()
	for vendor, file := range map[string]string{
		"comware": "LAB1-10-SW01-192.0.2.11.txt",
		"nxos":    "LAB2-LEF01-192.0.2.21.txt",
		"panos":   "LAB2-FW01-192.0.2.31.txt",
	} {
		data, err := os.ReadFile("../testdata/backup/" + file)
		if err != nil {
			t.Fatal(err)
		}
		const marker = "EXAMPLEONLY"
		if !strings.Contains(string(data), marker) {
			t.Fatalf("%s: missing synthetic credential", vendor)
		}
		doc := decode(t, vendor, string(data)).Posture.Config
		for i, line := range doc.Masked() {
			if strings.Contains(line, marker) {
				t.Errorf("%s: credential exposed on normalized line %d", vendor, i+1)
			}
		}
	}
}

func TestMaskCredentials(t *testing.T) {
	t.Parallel()
	const marker = "fixture-credential"
	tests := []struct{ vendor, line string }{
		{"comware", "key authentication cipher fixture-credential"},
		{"comware", "key authorization simple fixture-credential"},
		{"comware", "key accounting cipher fixture-credential"},
		{"comware", `secondary authentication 192.0.2.2 key simple "two fixture-credential"`},
		{"comware", `password simple "two fixture-credential"`},
		{"nxos", `username admin password 0 "two fixture-credential"`},
		{"comware", "snmp-agent usm-user v3 ops g authentication-mode sha fixture-credential privacy-mode aes128 fixture-credential"},
		{"comware", "ntp-service authentication-keyid 1 authentication-mode md5 fixture-credential"},
		{"ios", "server-private 192.0.2.10 key 7 fixture-credential"},
		{"ios", "ntp authentication-key 1 md5 fixture-credential"},
		{"ios", "snmp-server user ops group v3 auth md5 fixture-credential priv aes 128 fixture-credential"},
		{"nxos", "snmp-server user ops network-admin auth sha fixture-credential priv aes-128 fixture-credential localizedkey"},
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

func TestDetectionIncludesFirstLine(t *testing.T) {
	t.Parallel()
	registry := vendors.New(nil)
	for vendor, text := range map[string]string{
		"comware":   "sysname sw",
		"nxos":      "version 10.2(1)\nfeature nxapi",
		"ios":       "hostname sw",
		"hillstone": "hostname \"fw\"",
		"panos":     "set deviceconfig system hostname fw",
		"alteon":    "/c/sys/access",
	} {
		for _, prefix := range []string{"", "\ufeff", "\r\n"} {
			x, ok := registry.For(device.Device{}, prefix+text+"\r\n")
			if !ok || x.Vendor() != vendor {
				t.Errorf("first line not recognized as %s", vendor)
			}
		}
	}
}

func TestConflictingDialect(t *testing.T) {
	t.Parallel()
	reg := vendors.New(map[string]string{"leaf": "nxos"})
	for _, tc := range []struct {
		vendor, platform string
		conflict         bool
	}{
		{"h3c", "cisco_nxos", true}, {"leaf", "cisco_ios", true}, {"H3C", "comware", false}, {"leaf", "cisco_nxos", false}, {"unknown", "cisco_ios", false},
	} {
		if got := reg.ConflictingDialect(device.Device{Vendor: tc.vendor, Platform: tc.platform}); got != tc.conflict {
			t.Errorf("%+v got %v", tc, got)
		}
	}
}
