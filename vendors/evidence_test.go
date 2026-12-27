package vendors_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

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
		{"ios", "ntp source", baseline.FacetNTPSource},
		{"nxos", "ntp source-interface", baseline.FacetNTPSource},
		{"comware", "ntp-service source", baseline.FacetNTPSource},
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
		if tc.facet == baseline.FacetNTPSource && !ex.Coverage.Complete(baseline.FacetNTP) {
			t.Errorf("%s: missing global source invalidated host evidence", tc.vendor)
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
	unknown := decode(t, "ios", base+" authorization commands 15 UNKNOWN\n")
	if unknown.Coverage.Complete(baseline.FacetAAACommandAuthorization) || !unknown.Coverage.Complete(baseline.FacetManagementPaths) {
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

func TestMonitoringCapabilities(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		vendor                                          string
		traps, loggingSource, ntpSource, auth, commands bool
	}{
		{"comware", true, true, true, true, true},
		{"ios", true, true, true, true, true},
		{"nxos", true, true, true, true, true},
		{"hillstone", true, false, true, true, false},
		{"panos", false, false, false, true, false},
		{"alteon", false, false, false, false, false},
	} {
		ex := decode(t, tc.vendor, "")
		for dim, supported := range map[evidence.Dimension]bool{
			baseline.FacetSNMPTrapHosts: tc.traps, baseline.FacetLoggingSource: tc.loggingSource,
			baseline.FacetNTPSource: tc.ntpSource, baseline.FacetNTPAuth: tc.auth,
			baseline.FacetAAACommandAuthorization: tc.commands, baseline.FacetAAAAccounting: tc.commands,
		} {
			want := evidence.StatusUnsupported
			if supported {
				want = evidence.StatusComplete
			}
			if got := ex.Coverage.Status(dim); got != want {
				t.Errorf("%s %s: got %s, want %s", tc.vendor, dim, got, want)
			}
		}
	}
}

func TestTrapReceiverEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ vendor, prefix, vrf string }{
		{"comware", "snmp-agent target-host trap address udp-domain", "vpn-instance"},
		{"ios", "snmp-server host", "vrf"},
		{"nxos", "snmp-server host", "use-vrf"},
		{"hillstone", "snmp-server trap-host", "vrouter"},
	} {
		for _, bad := range []string{"", " version 2c", " 192.0.2.999", " 192.0.2.1/32", " 192.0.2.1 udp-port", " 192.0.2.1 udp-port 0", " 192.0.2.1 udp-port 65536", " 192.0.2.1 " + tc.vrf} {
			ex := decode(t, tc.vendor, tc.prefix+bad)
			if len(ex.Posture.SNMP.TrapHosts) != 0 || ex.Coverage.Status(baseline.FacetSNMPTrapHosts) != evidence.StatusPartial ||
				!ex.Coverage.Complete(baseline.FacetSNMP) {
				t.Errorf("%s %q: malformed receiver must affect only trap coverage: %+v", tc.vendor, bad, ex.Issues)
			}
		}
		for _, host := range []string{"trap-1.example", "2001:db8::1"} {
			ex := decode(t, tc.vendor, tc.prefix+" "+host)
			if len(ex.Posture.SNMP.TrapHosts) != 1 || ex.Posture.SNMP.TrapHosts[0].Host != host {
				t.Errorf("%s: lost receiver %s", tc.vendor, host)
			}
		}
		ex := decode(t, tc.vendor, tc.prefix+" 192.0.2.1 udp-port 10162 "+tc.vrf+" ops")
		hosts := ex.Posture.SNMP.TrapHosts
		if len(hosts) != 1 || hosts[0].Host != "192.0.2.1" || hosts[0].Port != 10162 || hosts[0].VRF != "ops" || hosts[0].Line != 1 {
			t.Errorf("%s: lost trap endpoint attributes: %+v", tc.vendor, hosts)
		}
	}
}

func TestLoggingSourceEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ vendor, prefix string }{
		{"comware", "info-center loghost source"},
		{"ios", "logging source-interface"},
		{"nxos", "logging source-interface"},
	} {
		ex := decode(t, tc.vendor, tc.prefix)
		if ex.Coverage.Status(baseline.FacetLoggingSource) != evidence.StatusPartial {
			t.Errorf("%s: truncated source reported complete", tc.vendor)
		}
		ex = decode(t, tc.vendor, tc.prefix+" Loopback0")
		if !ex.Coverage.Complete(baseline.FacetLoggingSource) || ex.Posture.Logging.Source != "Loopback0" || ex.Posture.Logging.SourceLine != 1 {
			t.Errorf("%s: lost source provenance: %+v", tc.vendor, ex.Posture.Logging)
		}
	}
}

func TestRemoteMethodEvidenceByFunction(t *testing.T) {
	t.Parallel()
	const base = "hwtacacs scheme tac\n primary authentication 192.0.2.1\n#\n" +
		"domain system\n authentication login hwtacacs-scheme tac local\n"
	for _, tc := range []struct {
		method               string
		affected, unaffected evidence.Dimension
	}{
		{"authorization command hwtacacs-scheme tac", baseline.FacetAAACommandAuthorization, baseline.FacetAAAAccounting},
		{"authorization command hwtacacs-scheme absent", baseline.FacetAAACommandAuthorization, baseline.FacetAAAAccounting},
		{"authorization command hwtacacs-scheme", baseline.FacetAAACommandAuthorization, baseline.FacetAAAAccounting},
		{"accounting login hwtacacs-scheme tac", baseline.FacetAAAAccounting, baseline.FacetAAACommandAuthorization},
		{"accounting command hwtacacs-scheme absent", baseline.FacetAAAAccounting, baseline.FacetAAACommandAuthorization},
		{"accounting command hwtacacs-scheme", baseline.FacetAAAAccounting, baseline.FacetAAACommandAuthorization},
	} {
		ex := decode(t, "comware", base+" "+tc.method+"\n#\n")
		if ex.Coverage.Status(tc.affected) != evidence.StatusPartial || !ex.Coverage.Complete(baseline.FacetAAA, baseline.FacetManagementPaths, tc.unaffected) {
			t.Errorf("%s: wrong function coverage: %+v", tc.method, ex.Issues)
		}
	}
}

func TestCiscoMissingGroupNames(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		vendor, command string
		dim             evidence.Dimension
	}{
		{"ios", "aaa new-model\naaa authorization commands 15 default group", baseline.FacetAAACommandAuthorization},
		{"ios", "aaa new-model\naaa accounting exec default start-stop group", baseline.FacetAAAAccounting},
		{"ios", "aaa new-model\naaa authentication login default group", baseline.FacetManagementPaths},
		{"nxos", "aaa authorization commands default group", baseline.FacetAAACommandAuthorization},
		{"nxos", "aaa accounting default group", baseline.FacetAAAAccounting},
		{"nxos", "aaa authentication login default group", baseline.FacetManagementPaths},
	} {
		ex := decode(t, tc.vendor, tc.command)
		if ex.Coverage.Status(tc.dim) != evidence.StatusPartial || !ex.Coverage.Complete(baseline.FacetAAA) {
			t.Errorf("%s: command %q affected wrong dimension: %+v", tc.vendor, tc.command, ex.Issues)
		}
	}
}
