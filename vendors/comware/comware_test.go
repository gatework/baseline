package comware_test

import (
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/vendors/comware"
)

func extract(tb testing.TB, text string) baseline.Extraction {
	tb.Helper()
	x := comware.New()
	doc, err := config.Parse(tb.Context(), text, x.Dialect(), parse.Limits{})
	if err != nil {
		tb.Fatal(err)
	}
	ex, err := x.Extract(tb.Context(), device.Device{ID: "sw1"}, doc)
	if err != nil {
		tb.Fatal(err)
	}
	return ex
}

func fixture(t *testing.T) baseline.Extraction {
	t.Helper()
	body, err := os.ReadFile("../../testdata/backup/LAB1-10-SW01-192.0.2.11.txt")
	if err != nil {
		t.Fatal(err)
	}
	return extract(t, string(body))
}

func TestExtractor_Extract(t *testing.T) {
	t.Parallel()
	ex := fixture(t)
	p := ex.Posture
	set, ok := p.AAA.Management("")
	tests := []struct {
		name string
		got  any
		want any
	}{
		{"hostname", p.Hostname, "LAB1-10-SW01"},
		{"default domain", p.AAA.Default, "ops"},
		{"management set found", ok, true},
		{"login methods", set.Login.String(), "tacacs:tac > local"},
		{"command accounting", set.CommandAccounting.String(), "tacacs:tac"},
		{"tacacs servers in rank order", baseline.Hosts(p.AAA.Servers(set.Login, "authentication")), []string{"198.51.100.1", "198.51.100.2"}},
		{"tacacs keyed", p.AAA.Servers(set.Login, "authentication")[0].Keyed, true},
		{"syslog in configured order", baseline.Hosts(p.Logging.Hosts), []string{"198.51.100.21", "198.51.100.20"}},
		{"syslog port", p.Logging.Hosts[0].Port, 5141},
		{"syslog source", p.Logging.Source, "Vlan-interface20"},
		{"ntp enabled", p.Time.NTPState, baseline.StateEnabled},
		{"ntp in configured order", baseline.Hosts(p.Time.NTP), []string{"198.51.100.11", "198.51.100.10"}},
		{"timezone", p.Time.Timezone.Offset, 8 * time.Hour},
		{"snmp versions", p.SNMP.Versions, []string{"v2c", "v3"}},
		{"snmp communities", len(p.SNMP.Communities), 2},
		{"snmp acl", p.SNMP.Communities[1].ACL, "2000"},
		{"trap host", baseline.Hosts(p.SNMP.TrapHosts), []string{"198.51.100.30"}},
		{"telnet", p.Services.Telnet.State, baseline.StateEnabled},
		{"ssh", p.Services.SSH.State, baseline.StateEnabled},
		{"http default off", p.Services.HTTP.State, baseline.StateDisabled},
		{"network-class users skipped", len(p.Accounts), 2},
		{"admin hashed", p.Accounts[0].Hashed, true},
		{"admin is admin", p.Accounts[0].Admin, true},
		{"test has no password", p.Accounts[1].PasswordSet, false},
		{"lines", len(p.Lines), 3},
		{"aux defaults to no auth", p.Lines[0].Auth, baseline.LineAuthNone},
		{"vty 0 4 scheme", p.Lines[1].Auth, baseline.LineAuthAAA},
		{"vty 0 4 ssh only", p.Lines[1].Protocols, []string{"ssh"}},
		{"vty 0 4 idle", p.Lines[1].Idle, 30 * time.Minute},
		{"vty 0 4 command authorization", p.Lines[1].CommandAuthorization, true},
		{"vty 5 63 locked", p.Lines[2].Usable(), false},
		{"dot1x", p.NAC.Dot1x, true},
		{"dot1x method", p.NAC.Method, "eap"},
		{"nac domains from ports", p.NAC.DomainBindings()[0].Domain, "lab"},
		{"interfaces", len(p.Interfaces), 3},
		{"edge port", p.Interfaces[0].Edge, true},
		{"vlan 1 default", p.Interfaces[1].AccessVLAN, 1},
		{"trunk", p.Interfaces[2].Mode, baseline.PortTrunk},
		{"acl", p.HasACL("2000"), true},
		{"dialect facet", ex.Coverage.Status(baseline.DialectFacet("comware")), evidence.StatusComplete},
		{"no issues", len(ex.Issues), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if !equal(tt.got, tt.want) {
				t.Errorf("got %v, want %v", tt.got, tt.want)
			}
		})
	}
}

func TestExtractor_Extract_secondaryOnlyScheme(t *testing.T) {
	t.Parallel()
	p := fixture(t).Posture
	g, ok := p.AAA.Group("rad")
	if !ok || len(g.Servers) != 1 || g.Servers[0].Rank != baseline.RankSecondary {
		t.Fatalf("rad = %+v", g)
	}
}

func TestExtractor_Extract_unrecognized(t *testing.T) {
	t.Parallel()
	ex := extract(t, "#\n ntp-service frobnicate 192.0.2.1\n#\nline vty 0 4\n bogus-option secret\n#\n")
	if ex.Coverage.Status(baseline.FacetNTP) != evidence.StatusPartial || ex.Coverage.Status(baseline.FacetLine) != evidence.StatusPartial {
		t.Fatalf("coverage %v", ex.Coverage)
	}
	for _, is := range ex.Issues {
		for _, f := range is.Fields {
			if strings.Contains(f.Value, "192.0.2.1") || strings.Contains(f.Value, "secret") {
				t.Errorf("issue leaks a value: %+v", is)
			}
		}
	}
}

func TestExtractor_Extract_defaultSystemDomain(t *testing.T) {
	t.Parallel()
	p := extract(t, "#\n sysname x\n#\n").Posture
	set, ok := p.AAA.Management("")
	if !ok || set.Login.Remote() || !set.Login.Has(baseline.MethodLocal) {
		t.Fatalf("system domain %+v %v", set, ok)
	}
}

func TestRules(t *testing.T) {
	t.Parallel()
	rules, err := comware.Rules()
	if err != nil || len(rules) == 0 {
		t.Fatalf("rules %d %v", len(rules), err)
	}
}

func FuzzExtract(f *testing.F) {
	body, err := os.ReadFile("../../testdata/backup/LAB1-10-SW01-192.0.2.11.txt")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(string(body))
	f.Add("#\nline vty 0 4\n idle-timeout x y\n#\n")
	f.Fuzz(func(t *testing.T, text string) {
		ex := extract(t, text)
		if ex.Posture == nil {
			t.Fatal("nil posture")
		}
	})
}

func equal(a, b any) bool {
	switch x := a.(type) {
	case []string:
		y, ok := b.([]string)
		return ok && slices.Equal(x, y)
	}
	return a == b
}

func TestEnabledBoundWLANAuthDomains(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("../../testdata/comware-wlan.txt")
	if err != nil {
		t.Fatal(err)
	}
	ex := extract(t, string(body))
	got := ex.Posture.NAC.DomainBindings()
	if !ex.Coverage.Status(baseline.FacetNAC).Complete() || len(got) != 2 {
		t.Fatalf("coverage %s, bindings %+v", ex.Coverage.Status(baseline.FacetNAC), got)
	}
	want := []baseline.NACDomain{
		{Domain: "guests", Method: "mac", Binding: "wlan service-template active", Line: 6, EnableLine: 7, BindingLine: 25},
		{Domain: "campus", Method: "dot1x", Binding: "wlan service-template fallback", Line: 2, EnableLine: 11, BindingLine: 30},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("bindings %+v, want %+v", got, want)
	}
	// A dangling binding is missing evidence, even when other templates decode.
	ex = extract(t, strings.Replace(string(body), "service-template retired\n#", "service-template undefined\n#", 1))
	if ex.Coverage.Status(baseline.FacetNAC) != evidence.StatusPartial || len(ex.Issues) == 0 {
		t.Fatal("missing referenced template did not degrade NAC coverage")
	}
}

func TestWiredControlAndIRFEvidence(t *testing.T) {
	t.Parallel()
	p := extract(t, " dot1x\n#\n mac-authentication\n#\nirf-port 1/1\n port group interface GE1/0/2\n#\n"+
		"interface GigabitEthernet1/0/1\n shutdown\n undo shutdown\n dot1x\n dot1x port-control authorized-force\n"+
		" mac-authentication\n undo mac-authentication\n#\ninterface GigabitEthernet1/0/2\n port link-aggregation group 7\n#\n").Posture
	i, j := p.Interfaces[0], p.Interfaces[1]
	if p.NAC.Wired != baseline.WiredSwitch || p.NAC.Dot1xLine != 1 || i.Shutdown || !i.Dot1x || i.Dot1xLine != 11 ||
		i.MACAuth || i.Control != baseline.ControlBypass || i.ControlLine != 12 ||
		j.Link.Kind != baseline.LinkIRF || j.Link.Line != 6 || j.Aggregate != "Bridge-Aggregation7" {
		t.Fatalf("wired %+v / %+v / %+v", p.NAC, i, j)
	}
}

func TestWiredProfilesAndManagementEvidence(t *testing.T) {
	t.Parallel()
	x := comware.New()
	doc, err := config.Parse(t.Context(), " version 7.1.070, Release 6343P08\n#\n snmp-agent sys-info version all\n"+
		" snmp-agent community read example-only acl 2000\n#\nline class vty\n protocol inbound ssh\n#\nline vty 0 4\n#\n"+
		"interface GigabitEthernet1/0/1\n port link-aggregation group 1\n#\n", x.Dialect(), parse.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		model, vendor string
		role          baseline.WiredRole
		agg           baseline.AggregateAuth
	}{
		{"S5130S-28P-EI", "h3c", baseline.WiredSwitch, baseline.AuthNotSupported},
		{"S5560X-30C-EI", "h3c", baseline.WiredSwitch, baseline.AuthOnGroup},
		{"", "h3c", baseline.WiredSwitch, ""},
		{"", "h3c_wireless", baseline.WiredOther, ""},
	} {
		ex, err := x.Extract(t.Context(), device.Device{ID: "sw", Model: tc.model, Vendor: tc.vendor}, doc)
		if err != nil {
			t.Fatal(err)
		}
		p := ex.Posture
		if p.NAC.Wired != tc.role || p.NAC.Aggregation != tc.agg || !slices.Equal(p.SNMP.VersionLines["v2c"], []int{3}) ||
			p.SNMP.Communities[0].ACLLine != 4 || p.Lines[0].ProtocolLine != 7 {
			t.Errorf("%s %s: NAC %+v, SNMP evidence %v, line %+v", tc.model, tc.vendor, p.NAC, p.SNMP.VersionLines, p.Lines[0])
		}
	}
}

func TestPortSecurityUsesEffectiveMode(t *testing.T) {
	t.Parallel()
	const global = " port-security enable\n#\ninterface GigabitEthernet1/0/1\n"
	const unresolved = global + " port-security port-mode future-mode\n#\n"
	x := extract(t, unresolved)
	if !x.Posture.NAC.Dot1xUnknown || x.Coverage.Status(baseline.FacetNAC) != evidence.StatusPartial {
		t.Fatal("an unresolved port-security mode cannot establish the global 802.1X state")
	}
	p := extract(t, unresolved+"interface GigabitEthernet1/0/2\n port-security port-mode userlogin-secure\n#\n").Posture
	if p.NAC.Dot1xUnknown || !p.NAC.Dot1x {
		t.Fatal("a known authenticator establishes deployment despite another unresolved mode")
	}
	if p := extract(t, " sysname LAB-SW\n#\n dot1x\n#\n").Posture; p.NAC.Wired != baseline.WiredUnknown {
		t.Fatal("an inventory without physical interfaces cannot rule out switching")
	}
	for _, tc := range []struct {
		commands string
		eap, mac bool
	}{
		{" dot1x\n", false, false},
		{" port-security port-mode userlogin-secure\n", true, false},
		{" port-security port-mode userlogin-secure-or-mac\n", true, true},
		{" port-security port-mode userlogin-secure\n undo port-security port-mode\n dot1x\n", false, false},
		{" port-security port-mode mac-authentication\n dot1x\n", false, true},
	} {
		p := extract(t, global+tc.commands+"#\n").Posture
		i := p.Interfaces[0]
		if p.NAC.Dot1x != tc.eap || i.Dot1x != tc.eap || i.MACAuth != tc.mac {
			t.Errorf("%q gives global %v port %v MAC %v", tc.commands, p.NAC.Dot1x, i.Dot1x, i.MACAuth)
		}
	}
}

func TestNumberedACLSourceEvidence(t *testing.T) {
	text := "ssh server enable\nssh server acl 2000\nsnmp-agent\nsnmp-agent community read simple EXAMPLEONLY acl 2002\n#\nacl number 2000 name MGMT\n rule 5 permit source 192.0.2.1 0 logging\n#\nacl number 2002\n rule 5 permit source 192.0.2.2 0 time-range MAYBE\n#\nreturn"
	ex := extract(t, text)
	p := ex.Posture
	a, alias := p.ACLs["2000"], p.ACLs["MGMT"]
	if a.Sources == nil || a.Sources != alias.Sources || !a.SourceRestricted() || !a.Sources.Contains(netip.MustParseAddr("192.0.2.1")) || a.Sources.Contains(netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("number and name must share proven range")
	}
	if !ex.Coverage.Complete(baseline.FacetSSHACLSources, baseline.FacetACL) || ex.Coverage.Status(baseline.FacetSNMPACLSources) != evidence.StatusPartial {
		t.Fatalf("unknown SNMP binding should not erase SSH evidence: %v", ex.Coverage)
	}
	ex = extract(t, strings.Replace(text, "acl number 2002", "acl basic name MGMT\n rule 0 permit\n#\nacl number 2002", 1))
	if ex.Posture.ACLs["2000"].Sources != nil || ex.Posture.ACLs["MGMT"].Sources != nil || ex.Coverage.Complete(baseline.FacetSSHACLSources) {
		t.Fatal("duplicate alias authorized a source range")
	}
}

func TestDuplicateWLANDefinitionBlocksDomainInference(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("../../testdata/comware-wlan.txt")
	if err != nil {
		t.Fatal(err)
	}
	conflicting := strings.Replace(string(body), "service-template fallback", "service-template active", 1)
	ex := extract(t, conflicting)
	if ex.Coverage.Status(baseline.FacetNAC) != evidence.StatusPartial || len(ex.Posture.NAC.Bindings) != 0 {
		t.Fatalf("conflicting template became a binding: %+v", ex.Posture.NAC.Bindings)
	}
	for _, issue := range ex.Issues {
		if issue.Source != nil && issue.Source.Line == 9 {
			return
		}
	}
	t.Fatalf("lost duplicate declaration line: %+v", ex.Issues)
}

func TestInvalidWirelessBindingsAreNotNACProof(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("../../testdata/comware-wlan.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		strings.Replace(string(body), "service-template enable", "portal domain\n service-template enable", 1),
		strings.Replace(string(body), "service-template enable", "portal apply web-server\n service-template enable", 1),
		strings.Replace(string(body), "vlan 10", "vlan xyz", 1),
		strings.Replace(string(body), "vlan 10", "vlan 4095", 1),
		strings.Replace(string(body), "return", "wlan ap lab-ap model new\n#\nreturn", 1),
	} {
		ex := extract(t, text)
		if ex.Coverage.Status(baseline.FacetNAC) != evidence.StatusPartial || len(ex.Posture.NAC.Bindings) > 0 {
			t.Fatal("conflicting binding became NAC proof")
		}
	}
}
