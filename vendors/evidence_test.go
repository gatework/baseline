package vendors_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/netops/config"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/vendors"
)

func TestCancelledExtraction(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	reg := vendors.New(nil)
	for _, vendor := range reg.Names() {
		d := device.Device{ID: "lab", Vendor: vendor}
		x, ok := reg.For(d, "")
		if !ok {
			t.Fatalf("missing vendor %s", vendor)
		}
		doc, err := config.Parse(t.Context(), "", x.Dialect(), parse.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.Extract(ctx, d, doc); !errors.Is(err, context.Canceled) {
			t.Errorf("%s ignored cancellation: %v", vendor, err)
		}
	}
}

func decode(t *testing.T, vendor, text string) baseline.Extraction {
	t.Helper()
	d := device.Device{ID: "lab", Vendor: vendor}
	x, ok := vendors.New(nil).For(d, text)
	if !ok {
		t.Fatalf("unknown vendor %q", vendor)
	}
	doc, err := config.Parse(t.Context(), text, x.Dialect(), parse.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	ex, err := x.Extract(t.Context(), d, doc)
	if err != nil {
		t.Fatal(err)
	}
	return ex
}

func TestIncompleteEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		vendor  string
		command string
		facet   evidence.Dimension
	}{
		{"ios", "ntp server vrf management", baseline.FacetNTP},
		{"ios", "ntp server 192.0.2.1 key", baseline.FacetNTP},
		{"ios", "ntp source", baseline.FacetNTP},
		{"nxos", "ntp server 192.0.2.1\nntp server", baseline.FacetNTP},
		{"nxos", "ntp server 192.0.2.1 use-vrf", baseline.FacetNTP},
		{"nxos", "logging server 192.0.2.1 port abc", baseline.FacetLogging},
		{"ios", "logging host 192.0.2.1 port 0", baseline.FacetLogging},
		{"comware", "info-center loghost 192.0.2.1 port 65536", baseline.FacetLogging},
		{"comware", "hwtacacs scheme tac\n primary authentication 192.0.2.1 port invalid", baseline.FacetAAA},
		{"comware", "hwtacacs scheme tac\n key authentication cipher", baseline.FacetAAA},
		{"comware", "domain system\n authentication login hwtacacs-scheme", baseline.FacetAAA},
		{"panos", "set deviceconfig system timezone America/New_York", baseline.FacetClock},
		{"panos", "set deviceconfig system ntp-servers primary-ntp-server ntp-server-address", baseline.FacetNTP},
		{"hillstone", "clock zone undecoded", baseline.FacetClock},
		{"hillstone", "logging syslog 192.0.2.1 udp invalid", baseline.FacetLogging},
		{"alteon", "/c/sys/ntp\n\ttzone unknown", baseline.FacetClock},
		{"alteon", "/c/sys/syslog\n\thst1 192.0.2.1 6 6 all 65536", baseline.FacetLogging},
	} {
		ex := decode(t, tc.vendor, tc.command)
		if ex.Coverage.Status(tc.facet) != evidence.StatusPartial || len(ex.Issues) == 0 {
			t.Errorf("%s: %q should be partial", tc.vendor, tc.command)
		}
		if len(ex.Posture.Logging.Hosts) != 0 || len(ex.Posture.Time.NTP) > 1 {
			t.Errorf("%s: malformed endpoint retained", tc.vendor)
		}
	}
}

func TestAdministrativeSourceUnion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ vendor, text string }{
		{"panos", "set deviceconfig system permitted-ip [ 0.0.0.0/1 128.0.0.0/1 ]\n" +
			"set deviceconfig system snmp-setting access-setting version v2c snmp-community-string lab"},
		{"panos", "set deviceconfig system permitted-ip [ ::/1 8000::/1 ]"},
		{"hillstone", "admin host range 0.0.0.0 127.255.255.255 ssh\nadmin host 128.0.0.0/1 ssh\ninterface MGT0 local\n manage ssh"},
		{"alteon", "/c/sys/access/sshd/on\n/c/sys/access/mgmt/add 0.0.0.0 128.0.0.0 ssh\n/c/sys/access/mgmt/add 128.0.0.0 128.0.0.0 ssh"},
	} {
		ex := decode(t, tc.vendor, tc.text)
		if !ex.Coverage.Complete(baseline.FacetSSHAccess) || ex.Posture.SSHAccess() != baseline.AccessUnrestricted {
			t.Errorf("%s: covering grants were considered restrictive", tc.vendor)
		}
		for _, c := range ex.Posture.SNMP.Communities {
			if c.ACL != "" {
				t.Errorf("%s: full permit set yielded an SNMP ACL", tc.vendor)
			}
		}
	}
}

func TestManagementACLsPreserveProtocolEvidence(t *testing.T) {
	t.Parallel()
	p := decode(t, "alteon", "/c/sys/access/sshd/on\n"+
		"/c/sys/access/mgmt/add 192.0.2.0 255.255.255.0 ssh\n"+
		"/c/sys/access/mgmt/add 198.51.100.0 255.255.255.0 snmp\n"+
		"/c/sys/ssnmp\n\trcomm lab").Posture
	ssh, snmp := p.ACLs[p.Services.SSH.ACL], p.ACLs[p.SNMP.Communities[0].ACL]
	if ssh.Line != 2 || snmp.Line != 3 || !ssh.Sources.Contains(netip.MustParseAddr("192.0.2.1")) ||
		!snmp.Sources.Contains(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("appliance ACLs were merged across protocols")
	}
	p = decode(t, "hillstone", "admin host any ssh\nadmin host 192.0.2.1 ssh\ninterface MGT0 local\n manage ssh").Posture
	if p.SSHAccess() != baseline.AccessUnrestricted || p.Services.SSH.AccessLine != 1 {
		t.Fatal("a narrower grant hid the evidence of unrestricted access")
	}
}

func TestEffectiveServiceAndManagerAttributes(t *testing.T) {
	t.Parallel()
	p := decode(t, "nxos", "feature nxapi\nnxapi http port 80\nno nxapi http").Posture
	if p.Services.HTTP.State != baseline.StateDisabled || p.Services.HTTP.Line != 3 || !p.Services.HTTPS.State.Enabled() {
		t.Fatal("explicit HTTP disable did not override HTTP listener")
	}
	p = decode(t, "hillstone", "snmp-server manager\nsnmp-server host 192.0.2.1 version 2c community ops ro\n"+
		"snmp-server host 192.0.2.2 version 2c community ops rw\n"+
		"logging syslog 198.51.100.1 vrouter a udp 514\nlogging syslog 198.51.100.1 vrouter b udp 5514").Posture
	if len(p.SNMP.Communities) != 1 || !p.SNMP.Communities[0].Write || p.SNMP.Communities[0].Line != 3 {
		t.Fatal("later manager's write access or evidence was lost")
	}
	if len(p.Logging.Hosts) != 2 || p.Logging.Hosts[1].VRF != "b" || p.Logging.Hosts[1].Port != 5514 {
		t.Fatal("different logging associations were collapsed")
	}
}

func TestNXOSExplicitNone(t *testing.T) {
	t.Parallel()
	ex := decode(t, "nxos", "aaa authorization commands default none\naaa accounting default none\nline vty\n")
	l := ex.Posture.Lines[0]
	if l.CommandAuthorization || l.CommandAccounting {
		t.Fatal("none interpreted as remote command authorization or accounting")
	}
}

func TestIOSCommandOverride(t *testing.T) {
	t.Parallel()
	const base = "aaa new-model\n" +
		"tacacs-server host 192.0.2.1 key 7 dummy\n" +
		"aaa authorization commands 15 default group tacacs+ local\n" +
		"aaa accounting commands 15 default start-stop group tacacs+\n" +
		"aaa authorization commands 15 SKIP none\naaa accounting commands 15 SKIP none\n" +
		"line vty 0 4\n authorization commands 15 SKIP\n accounting commands 15 SKIP\nline vty 5 15\n"
	ex := decode(t, "ios", base)
	lines := ex.Posture.Lines
	if len(lines) != 2 || !ex.Coverage.Complete(baseline.FacetAAA, baseline.FacetManagementPaths) {
		t.Fatalf("unexpected coverage %v", ex.Issues)
	}
	if lines[0].CommandAuthorization || lines[0].CommandAccounting || lines[0].CommandAuthorizationLine != 8 ||
		lines[0].CommandAccountingLine != 9 || !lines[1].CommandAuthorization || !lines[1].CommandAccounting {
		t.Fatalf("incorrect command precedence: %+v", lines)
	}
	if decode(t, "ios", base+" authorization commands 15 UNKNOWN\n").Coverage.Complete(baseline.FacetManagementPaths) {
		t.Fatal("missing explicit command list fell back to the default")
	}
}

func TestProtocolScopedAAA(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ vendor, text string }{
		{"panos", "set deviceconfig system authentication-profile remote\n" +
			"set shared authentication-profile remote method tacplus server-profile same\n" +
			"set shared server-profile tacplus same server primary address 192.0.2.1\n" +
			"set shared server-profile radius same server primary address 192.0.2.2"},
		{"ios", "aaa new-model\naaa authentication login default group TAC local\n" +
			"aaa group server tacacs+ TAC\n server name same\ntacacs server same\n address ipv4 192.0.2.1\n" +
			"radius server same\n address ipv4 192.0.2.2"},
	} {
		ex := decode(t, tc.vendor, tc.text)
		a := ex.Posture.AAA
		login, _ := a.Management("")
		hosts, ok := a.ServerHosts(login.Login, "authentication")
		if !ok || len(hosts) != 1 || hosts[0] != "192.0.2.1" {
			t.Errorf("%s: protocol selection resolved to %v", tc.vendor, hosts)
		}
	}
}
