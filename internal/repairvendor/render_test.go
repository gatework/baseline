package repairvendor_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/repairvendor"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/vendors"
)

func input(t *testing.T, name, platform string, id assess.RuleID) remediate.RenderInput {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return inputText(t, string(b), platform, id)
}

func inputText(t *testing.T, text, platform string, id assess.RuleID) remediate.RenderInput {
	t.Helper()
	d := device.Device{ID: "test", Vendor: platform}
	x, ok := vendors.New(nil).For(d, text)
	if !ok {
		t.Fatal("vendor")
	}
	doc, err := config.Parse(t.Context(), text, x.Dialect(), parse.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	ex, err := x.Extract(t.Context(), d, doc)
	if err != nil {
		t.Fatal(err)
	}
	return remediate.RenderInput{Device: report.Device{Vendor: x.Vendor(), Device: d, Coverage: ex.Coverage}, Posture: ex.Posture, Rules: []assess.RuleID{id}, Params: map[assess.RuleID]map[string]any{}, Targets: map[assess.RuleID]remediate.Target{}}
}

func TestServerPlans(t *testing.T) {
	tests := []struct {
		file, platform string
		rule           assess.RuleID
		want           []string
		cmd, undo      string
		manual         bool
	}{
		{"remediate/campus.txt", "h3c", "ntp.servers", []string{"198.51.100.10", "198.51.100.12"}, "ntp-service unicast-server 198.51.100.12", "undo ntp-service unicast-server 198.51.100.12", false},
		{"remediate/campus.txt", "h3c", "logging.hosts", []string{"198.51.100.22", "198.51.100.23"}, "info-center loghost 198.51.100.23 port 5141", "", false},
		{"backup/LAB2-LEF01-192.0.2.21.txt", "cisco_nxos", "logging.hosts", []string{"198.51.100.20", "198.51.100.23"}, "logging server 198.51.100.23 5 use-vrf management", "", false},
		{"backup/LAB2-FW01-192.0.2.31.txt", "palo_alto", "ntp.servers", []string{"198.51.100.10", "198.51.100.12"}, "set deviceconfig system ntp-servers secondary-ntp-server ntp-server-address 198.51.100.12", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.platform+"/"+string(tt.rule), func(t *testing.T) {
			in := input(t, tt.file, tt.platform, tt.rule)
			in.Targets[tt.rule] = remediate.Target{Approved: true}
			in.Params[tt.rule] = map[string]any{"servers": tt.want, "order": "strict", "min": 2, "exclusive": tt.manual}
			r := repairvendor.Render(in)
			if len(r.Stages) != 1 || len(r.Stages[0].Commands) != 1 || r.Stages[0].Commands[0].Text != tt.cmd {
				t.Fatalf("unexpected repair %+v", r)
			}
			if tt.undo != "" && (len(r.Stages[0].Rollback) != 1 || r.Stages[0].Rollback[0].Text != tt.undo) {
				t.Fatalf("missing scoped inverse %+v", r)
			}
			in.Params[tt.rule]["servers"] = []string{"198.51.100.11\nquit"}
			if repairvendor.Render(in).Status != remediate.Blocked {
				t.Fatal("accepted unsafe target")
			}
		})
	}
}

func TestMonitoringKeepsPolicyAndPartialState(t *testing.T) {
	in := input(t, "remediate/campus.txt", "h3c", "logging.hosts")
	in.Params["logging.hosts"] = map[string]any{"servers": []string{"198.51.100.23"}, "order": "any", "exclusive": true, "min": 1}
	if repairvendor.Render(in).Status != remediate.Blocked {
		t.Fatal("retired unapproved receiver")
	}
	in.Device.Device.Vendor = "centec"
	if repairvendor.Render(in).Status != remediate.Blocked {
		t.Fatal("used Cisco syntax on Centec")
	}
}

func TestSecurityMigration(t *testing.T) {
	in := input(t, "remediate/campus.txt", "h3c", "snmp.default_community")
	line := in.Posture.SNMP.Communities[0].Line
	in.Subject = assess.NewSubject("snmp-community-ref", "line-"+strconv.Itoa(line))
	in.Lines = []int{1, line}
	tgt := remediate.Target{Approved: true, ACL: "2000", ManagementSource: "192.0.2.3", CredentialRef: "monitor@2", PreviousCredentialRef: "monitor@1", FallbackAccount: "admin", ServerGroup: "admin-aaa"}
	in.Targets[in.Rules[0]] = tgt
	r := repairvendor.Render(in)
	if r.Status != remediate.Manual || len(r.Stages) != 2 || r.Stages[0].Verify != "snmp_poll" || !r.Stages[1].Commands[0].Sensitive {
		t.Fatalf("migration %+v", r)
	}
	b, err := json.Marshal(r)
	if err != nil || strings.Contains(string(b), "public") || !strings.Contains(string(b), "{{secret:monitor@1}}") {
		t.Fatal("unsafe secret binding")
	}
	tgt.ManagementSource = "203.0.113.3"
	in.Targets[in.Rules[0]] = tgt
	if repairvendor.Render(in).Status != remediate.Blocked {
		t.Fatal("ACL denied independent monitoring origin")
	}
	tgt.ManagementSource = "192.0.2.3"
	for _, tt := range []struct {
		rule          assess.RuleID
		key, expected string
	}{
		{"line.vty_ssh_only", "vty 0 4", "protocol inbound ssh"},
		{"service.ssh_acl", "ssh", "ssh server acl 2000"},
		{"aaa.servers", "mgmt", "secondary authentication 198.51.100.202"},
	} {
		in.Rules = []assess.RuleID{tt.rule}
		in.Subject = assess.NewSubject("object", tt.key)
		in.Targets[tt.rule] = tgt
		in.Params[tt.rule] = map[string]any{"servers": []string{"198.51.100.201", "198.51.100.202"}, "order": "strict", "min": 2}
		r := repairvendor.Render(in)
		if len(r.Stages) != 1 || !slices.ContainsFunc(r.Stages[0].Commands, func(c change.Command) bool { return c.Text == tt.expected }) {
			t.Fatalf("%s: %+v", tt.rule, r)
		}
	}
}

func TestWiredScope(t *testing.T) {
	in := input(t, "remediate/campus.txt", "h3c", "nac.ports")
	in.Device.WiredDeployment = &baseline.WiredDeployment{Configuration: baseline.WiredConfigured}
	in.Targets["nac.ports"] = remediate.Target{Approved: true, Domain: "users"}
	in.Port = &baseline.PortDecision{Name: "GigabitEthernet1/0/2", State: baseline.PortFail, Mode: baseline.PortAccess, Shutdown: true}
	r := repairvendor.Render(in)
	if len(r.Stages) != 1 || r.Stages[0].Verify != "config_only" || slices.ContainsFunc(r.Stages[0].Commands, func(c change.Command) bool { return strings.Contains(c.Text, "shutdown") }) {
		t.Fatalf("shutdown state %+v", r)
	}
	in.Port.Link = baseline.PortLink{Kind: baseline.LinkReciprocal}
	if repairvendor.Render(in).Status != remediate.Blocked {
		t.Fatal("configured uplink")
	}
	in.Port.Link = baseline.PortLink{}
	in.Device.WiredDeployment.Configuration = baseline.WiredGlobalOnly
	if repairvendor.Render(in).Status != remediate.Blocked {
		t.Fatal("enabled NAC on unstaged switch")
	}
}

func TestWiredPlanVerifiesInferredDomain(t *testing.T) {
	const id assess.RuleID = "nac.ports"
	in := input(t, "remediate/campus.txt", "h3c", id)
	p := in.Posture
	d := in.Device
	d.Device.Mgmt = netip.MustParseAddr("192.0.2.11")
	p.Device = d.Device
	d.WiredDeployment = &baseline.WiredDeployment{Configuration: baseline.WiredConfigured}
	d.Source = report.Source{Status: backup.StatusAvailable, Digest: p.Config.RawDigest()}
	d.Coverage = d.Coverage.With(baseline.FacetNAC, evidence.StatusComplete)
	port := baseline.PortDecision{Name: "GigabitEthernet1/0/2", Mode: baseline.PortAccess, State: baseline.PortFail, Shutdown: true}
	d.PortAccess = &baseline.PortAssessment{Status: baseline.PortsEvaluated, Ports: []baseline.PortDecision{port}}
	d.Rules = []assess.RuleOutcome{{Rule: id, State: assess.RuleRan, Findings: 1}}
	d.Results = []report.Result{{Finding: assess.Finding{Rule: id, Subject: assess.NewSubject("device", d.Device.Label()), Fields: []evidence.Field{{Key: "interface", Value: port.Name}}}}}
	if p.Interfaces[0].Dot1xDomain != "users" || p.Interfaces[0].Domain != "mac-users" {
		t.Fatal("lost independent wired authentication domain")
	}
	reported := report.Report{SchemaVersion: report.SchemaVersion, Devices: []report.Device{d}, Checks: []report.Check{{ID: id, Requires: []evidence.Dimension{baseline.FacetNAC}}}}
	targets := remediate.Targets{d.Device.ID: {id: {Approved: true}}}
	plan, err := remediate.Build(nil, reported, map[string]*baseline.Posture{d.Device.ID: p}, repairvendor.Render, targets)
	if err != nil {
		t.Fatal(err)
	}
	a := plan.Devices[0].Actions[0]
	if a.Status != remediate.Manual || a.Targets[id].Domain != "users" {
		t.Fatalf("effective domain missing from plan: %+v", a)
	}
	if !repairvendor.WiredPathVerified(p, a) {
		t.Fatal("reviewed domain did not resolve to RADIUS")
	}
	withoutRadius := *p
	withoutRadius.AAA = baseline.AAA{}
	if repairvendor.WiredPathVerified(&withoutRadius, a) {
		t.Fatal("same domain with a missing RADIUS group accepted")
	}
	d.PortAccess.Ports[0].State = baseline.PortPass
	d.PortAccess.Ports[0].Dot1x = true
	p.Interfaces[1].Domain = "users"
	p.Interfaces[1].Dot1xDomain = "other"
	if a.Satisfied(d, p) {
		t.Fatal("wrong 802.1X domain hidden by MAC domain")
	}
	p.Interfaces[1].Domain = "mac-users"
	p.Interfaces[1].Dot1xDomain = "users"
	if !a.Satisfied(d, p) {
		t.Fatal("reviewed 802.1X port domain was not recognized")
	}
	d.PortAccess.Ports[0].Aggregate = "Bridge-Aggregation1"
	if a.Satisfied(d, p) {
		t.Fatal("replacement aggregate member counted as the reviewed access port")
	}
}

func TestWiredGlobalPortSecurity(t *testing.T) {
	b, err := os.ReadFile("../../testdata/remediate/campus.txt")
	if err != nil {
		t.Fatal(err)
	}
	const id assess.RuleID = "nac.ports"
	base := strings.Replace(string(b), " dot1x mandatory-domain users", " port-security port-mode userlogin\n dot1x mandatory-domain users", 1)
	for _, tc := range []struct {
		name, global string
		active       bool
	}{
		{"active", " port-security enable", true},
		{"reset", " port-security enable\n undo port-security enable", false},
		{"re-enabled", " undo port-security enable\n port-security enable", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := inputText(t, strings.Replace(base, " dot1x\n", " dot1x\n"+tc.global+"\n", 1), "h3c", id)
			if !in.Posture.NAC.Dot1x || in.Posture.NAC.PortSecurity != tc.active {
				t.Fatal("unexpected effective authenticator mode")
			}
			in.Device.WiredDeployment = &baseline.WiredDeployment{Configuration: baseline.WiredConfigured}
			in.Port = &baseline.PortDecision{Name: "GigabitEthernet1/0/2", State: baseline.PortFail, Mode: baseline.PortAccess, Shutdown: true}
			in.Targets[id] = remediate.Target{Approved: true, Domain: "users"}
			a := remediate.Action{Rules: in.Rules, Targets: in.Targets}
			want := remediate.Manual
			if tc.active {
				want = remediate.Blocked
			}
			if repairvendor.Render(in).Status != want || repairvendor.WiredPathVerified(in.Posture, a) == tc.active {
				t.Fatal("standalone 802.1X repair did not respect global port-security state")
			}
		})
	}
}

func TestReviewedACLSourceSet(t *testing.T) {
	for _, tc := range []struct {
		rule               string
		restricted, allows bool
	}{
		{"permit source 192.0.2.0 0.0.0.255", true, true},
		{"deny source 192.0.2.0 0.0.0.255\n rule 5 permit", true, false},
		{"permit", false, true},
		{"permit source 0.0.0.0 127.255.255.255\n rule 5 permit source 128.0.0.0 127.255.255.255", false, true},
	} {
		in := inputText(t, "sysname LAB\n#\nacl basic 2000\n rule 0 "+tc.rule+"\n#\nreturn", "h3c", "service.ssh_acl")
		a := in.Posture.ACLs["2000"]
		if a.Sources == nil || a.SourceRestricted() != tc.restricted || a.Sources.Contains(netip.MustParseAddr("192.0.2.11")) != tc.allows {
			t.Fatalf("wrong source assessment for %q", tc.rule)
		}
	}
	in := inputText(t, "sysname LAB\n#\nacl basic 2000\n rule 0 permit source\n#\nreturn", "h3c", "service.ssh_acl")
	if in.Device.Coverage.Complete(baseline.FacetACLSources) || in.Posture.ACLs["2000"].Sources != nil {
		t.Fatal("unparsed source produced complete ACL evidence")
	}
}

func TestQualifiedSyslogAddition(t *testing.T) {
	const id assess.RuleID = "logging.hosts"
	in := input(t, "backup/LAB1-10-SW01-192.0.2.11.txt", "h3c", id)
	in.Params[id] = map[string]any{"order": "any", "endpoints": []string{"198.51.100.20 port=5141 vrf=LAB source=Vlan-interface20"}}
	r := repairvendor.Render(in)
	if len(r.Stages) != 1 || len(r.Stages[0].Commands) != 1 || r.Stages[0].Commands[0].Text != "info-center loghost vpn-instance LAB 198.51.100.20 port 5141" {
		t.Fatalf("unexpected additive change: %+v", r)
	}
	in.Params[id]["endpoints"] = []string{"198.51.100.40 port=5141 source=LoopBack0"}
	if repairvendor.Render(in).Status != remediate.Blocked {
		t.Fatal("global source mismatch accepted")
	}
}

func TestIOSLoggedSourceACL(t *testing.T) {
	in := inputText(t, "hostname LAB\n!\nip access-list standard MGMT\n 10 permit 192.0.2.0 0.0.0.255 log\n 20 deny any log\n!\nend", "cisco_ios", "service.ssh_acl")
	a := in.Posture.ACLs["MGMT"]
	if !in.Device.Coverage.Complete(baseline.FacetACL) || !a.SourceRestricted() || !a.Sources.Contains(netip.MustParseAddr("192.0.2.10")) {
		t.Fatal("logged ACL changed the effective source predicate")
	}
}

func TestReviewCannotInheritVendorOrBypassApprovedProtocol(t *testing.T) {
	t.Parallel()
	in := input(t, "remediate/campus.txt", "h3c", "ntp.servers")
	in.Params[in.Rules[0]] = map[string]any{"endpoints": []string{"198.51.100.10", "127.0.0.1"}, "order": "any"}
	if r := repairvendor.Render(in); r.Status != remediate.Blocked || len(r.Stages) > 0 {
		t.Fatalf("loopback target %+v", r)
	}
	in.Device.Device.Platform = "h3c"
	in.Device.Device.Vendor = ""
	in.Params[in.Rules[0]] = map[string]any{"servers": []string{"198.51.100.10", "198.51.100.12"}, "order": "any"}
	if r := repairvendor.Render(in); r.Status != remediate.Manual || len(r.Stages) != 1 {
		t.Fatalf("platform-only review %+v", r)
	}
	in.Device.Device.Platform = "centec"
	in.Device.Device.Vendor = "ios"
	if r := repairvendor.Render(in); r.Status != remediate.Blocked {
		t.Fatalf("mismatched platform %+v", r)
	}

	in = input(t, "remediate/campus.txt", "h3c", "aaa.login_remote")
	in.Subject = assess.NewSubject("aaa", "mgmt")
	in.Targets[in.Rules[0]] = remediate.Target{Approved: true, ManagementSource: "192.0.2.1", FallbackAccount: "admin", ServerGroup: "rad"}
	in.Params[in.Rules[0]] = map[string]any{"protocol": "tacacs"}
	if r := repairvendor.Render(in); r.Status != remediate.Blocked || len(r.Stages) > 0 {
		t.Fatalf("wrong protocol %+v", r)
	}
}
