package check_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
)

func run(t *testing.T, p *baseline.Posture, cov evidence.Coverage, policy string) assess.Assessment {
	t.Helper()
	cat, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := assess.DecodePolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	e, err := assess.NewEngine(cat, pol, assess.Options{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.Run(t.Context(), p, cov)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func full(t *testing.T) evidence.Coverage {
	t.Helper()
	p := &baseline.Posture{Services: baseline.Services{Telnet: baseline.Service{State: baseline.StateDisabled}}}
	return baseline.NewTally("d", "comware", baseline.Facets()...).Result(p).Coverage
}

// posture is a compliant device; tests break one aspect at a time.
func posture() *baseline.Posture {
	tac := baseline.MethodList{{Kind: baseline.MethodGroup, Protocol: "tacacs", Group: "tac"}, {Kind: baseline.MethodLocal}}
	ordered := func(hosts ...string) []baseline.Server {
		out := make([]baseline.Server, len(hosts))
		for i, h := range hosts {
			out[i] = baseline.Server{Host: h, Rank: baseline.RankOrdered, Line: 10 + i}
		}
		return out
	}
	return &baseline.Posture{
		Device: device.Device{ID: "d", Name: "sw"},
		AAA: baseline.AAA{Default: "ops",
			Groups: []baseline.ServerGroup{{Name: "tac", Protocol: "tacacs", Servers: []baseline.Server{
				{Host: "10.0.0.1", Rank: baseline.RankPrimary, Keyed: true}, {Host: "10.0.0.2", Rank: baseline.RankSecondary, Keyed: true},
			}}},
			Sets: []baseline.MethodSet{{Name: "ops", Login: tac, Authorization: tac, Commands: tac, Accounting: tac, CommandAccounting: tac[:1]}},
		},
		Logging: baseline.Logging{State: baseline.StateEnabled, Hosts: ordered("10.0.1.1"), Source: "Vlan10"},
		Time: baseline.Time{NTPState: baseline.StateEnabled, NTP: ordered("10.0.2.1", "10.0.2.2"), Source: "Vlan10", Auth: true,
			Timezone: baseline.Timezone{Offset: 8 * 3600e9, Set: true}},
		SNMP: baseline.SNMP{State: baseline.StateEnabled, Versions: []string{"v3"}, Location: "dc1",
			Users: []baseline.SNMPUser{{Name: "ops", Auth: true, Privacy: true}}, TrapHosts: ordered("10.0.3.1")},
		Lines: []baseline.Line{
			{Kind: baseline.LineConsole, Auth: baseline.LineAuthAAA, Idle: 5 * 60e9, IdleSet: true},
			{Kind: baseline.LineVTY, Range: "0 4", Auth: baseline.LineAuthAAA, Protocols: []string{"ssh"}, Idle: 10 * 60e9, IdleSet: true,
				CommandAuthorization: true, CommandAccounting: true},
		},
		Services: baseline.Services{SSH: baseline.Service{State: baseline.StateEnabled, ACL: "2000"}},
		Accounts: []baseline.Account{{Name: "netadmin", PasswordSet: true, Hashed: true, Services: []string{"ssh"}}},
		NAC:      baseline.NAC{Wired: baseline.WiredSwitch, Dot1x: true, Method: "eap", Bindings: []baseline.NACDomain{{Domain: "sha"}}},
		Interfaces: []baseline.Interface{
			{Name: "Gi1/0/1", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, AccessVLAN: 20, Edge: true, Dot1x: true},
			{Name: "Gi1/0/48", Kind: baseline.InterfacePhysical, Mode: baseline.PortTrunk, Description: "uplink", Link: baseline.PortLink{Kind: baseline.LinkVPC}},
		},
		ACLs: map[string]baseline.ACL{"2000": {Name: "2000", Rules: 1}},
	}
}

func rules(a assess.Assessment) []assess.RuleID {
	var out []assess.RuleID
	for _, f := range a.Findings {
		if !slices.Contains(out, f.Rule) {
			out = append(out, f.Rule)
		}
	}
	slices.Sort(out)
	return out
}

func TestRules_compliantPosture(t *testing.T) {
	t.Parallel()
	a := run(t, posture(), full(t), "")
	if len(a.Findings) != 0 {
		t.Fatalf("findings on a compliant posture: %+v", a.Findings)
	}
}

func TestRules_violations(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(p *baseline.Posture)
		policy string
		want   []assess.RuleID
	}{
		{"telnet", func(p *baseline.Posture) { p.Services.Telnet.State = baseline.StateEnabled }, "", []assess.RuleID{"service.telnet"}},
		{"public community", func(p *baseline.Posture) {
			p.SNMP.Communities = []baseline.Community{{Name: secret.New("Public"), ACL: "2000"}}
			p.SNMP.Versions = []string{"v2c"}
		}, "rules: {snmp.v3_only: {enabled: false}}", []assess.RuleID{"snmp.default_community"}},
		{"ntp order", func(p *baseline.Posture) { p.Time.NTP[0], p.Time.NTP[1] = p.Time.NTP[1], p.Time.NTP[0] },
			"rules: {ntp.servers: {params: {servers: [10.0.2.1, 10.0.2.2]}}}", []assess.RuleID{"ntp.servers"}},
		{"ntp order any", func(p *baseline.Posture) { p.Time.NTP[0], p.Time.NTP[1] = p.Time.NTP[1], p.Time.NTP[0] },
			"rules: {ntp.servers: {params: {servers: [10.0.2.1, 10.0.2.2], order: any}}}", nil},
		{"login local first", func(p *baseline.Posture) {
			p.AAA.Sets[0].Login = baseline.MethodList{{Kind: baseline.MethodLocal}}
		}, "", []assess.RuleID{"aaa.login_remote", "aaa.servers"}},
		{"no local fallback", func(p *baseline.Posture) { p.AAA.Sets[0].Login = p.AAA.Sets[0].Login[:1] }, "", []assess.RuleID{"aaa.login_fallback"}},
		{"secondary only", func(p *baseline.Posture) {
			p.AAA.Groups = append(p.AAA.Groups, baseline.ServerGroup{Name: "rad", Servers: []baseline.Server{
				{Host: "x", Rank: baseline.RankSecondary, Function: "authentication"}}})
		}, "", []assess.RuleID{"aaa.server_rank"}},
		{"vty telnet", func(p *baseline.Posture) { p.Lines[1].Protocols = []string{"ssh", "telnet"} }, "", []assess.RuleID{"line.vty_ssh_only"}},
		{"ssh without acl", func(p *baseline.Posture) { p.Services.SSH.ACL = "" }, "", []assess.RuleID{"service.ssh_acl"}},
		{"undefined acl", func(p *baseline.Posture) { p.Services.SSH.ACL = "3000" }, "", []assess.RuleID{"service.ssh_acl"}},
		{"idle never", func(p *baseline.Posture) { p.Lines[0].Idle = 0 }, "", []assess.RuleID{"line.idle_timeout"}},
		{"timezone", func(p *baseline.Posture) { p.Time.Timezone.Offset = 0 }, "", []assess.RuleID{"clock.timezone"}},
		{"forbidden account", func(p *baseline.Posture) { p.Accounts[0].Name = "test123" }, "", []assess.RuleID{"account.forbidden"}},
		{"plain password", func(p *baseline.Posture) { p.Accounts[0].Hashed = false }, "", []assess.RuleID{"account.password_hash"}},
		{"cannot login without password", func(p *baseline.Posture) {
			p.Accounts[0].PasswordSet, p.Accounts[0].Services = false, []string{}
		}, "", nil},
		{"nac domain by region", func(p *baseline.Posture) {}, "rules: {nac.domain: {params: {domain: ckg}}}", []assess.RuleID{"nac.domain"}},
		{"port without nac", func(p *baseline.Posture) {
			p.Interfaces[0].Dot1x, p.Interfaces[1].Dot1x = false, true
		}, "", []assess.RuleID{"nac.ports"}},
		{"port exempt by description", func(p *baseline.Posture) {
			p.Interfaces[0].Dot1x, p.Interfaces[0].Description = false, "AP-uplink"
			p.Interfaces[1].Dot1x = true
		}, "rules: {nac.ports: {params: {exempt_descriptions: ['ap-*']}}}", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := posture()
			tt.mutate(p)
			if got := rules(run(t, p, full(t), tt.policy)); !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRules_unsupportedFacetSkips(t *testing.T) {
	t.Parallel()
	p := posture()
	p.Lines = nil
	cov := baseline.NewTally("d", "panos", baseline.FacetAAA, baseline.FacetService, baseline.FacetACL).Result(p).Coverage
	a := run(t, p, cov, "")
	for _, o := range a.Rules {
		if o.Rule == "line.vty_aaa" && o.State != assess.RuleSkipped {
			t.Fatalf("line.vty_aaa %s, want skipped", o.State)
		}
	}
	for _, f := range a.Findings {
		if f.Rule == "nac.dot1x" {
			t.Fatal("nac.dot1x reported on a vendor without 802.1X")
		}
	}
}

func TestCommunityFindingsRedactNames(t *testing.T) {
	t.Parallel()
	p := posture()
	p.SNMP.Communities = []baseline.Community{
		{Name: secret.New("PuBliC"), ACL: "2000", Line: 17},
		{Name: secret.New("Private"), ACL: "2000", Line: 18},
		{Name: secret.New("Lab-Only-Example"), Write: true, Line: 19},
	}
	a := run(t, p, full(t), "rules: {snmp.default_community: {params: {forbidden: [public, private, lab-only-example]}}}")
	body, err := json.Marshal(a.Findings)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"public", "private", "lab-only-example"} {
		if strings.Contains(strings.ToLower(string(body)), name) {
			t.Errorf("credential appears in serialized findings")
		}
	}
	subjects := map[assess.RuleID][]string{}
	for _, f := range a.Findings {
		subjects[f.Rule] = append(subjects[f.Rule], f.Subject.Key())
		if len(f.Evidence) != 1 || f.Evidence[0].Line < 17 || f.Evidence[0].Line > 19 {
			t.Errorf("%s missing source line", f.Rule)
		}
	}
	for rule, want := range map[assess.RuleID][]string{
		"snmp.default_community": {"line-17", "line-18", "line-19"},
		"snmp.community_acl":     {"line-19"},
		"snmp.write_community":   {"write"},
	} {
		if got := subjects[rule]; !slices.Equal(got, want) {
			t.Errorf("%s subjects differ from expected safe identifiers", rule)
		}
	}
}

func TestCommunityWaiverIdentityWithoutUniqueLines(t *testing.T) {
	t.Parallel()
	p := posture()
	p.SNMP.Communities = []baseline.Community{
		{Name: secret.New("One"), ACL: "2000"},
		{Name: secret.New("Two"), ACL: "2000", Line: 8},
		{Name: secret.New("Three"), ACL: "2000", Line: 8},
	}
	a := run(t, p, full(t), "rules: {snmp.default_community: {params: {forbidden: [one, two, three]}}}")
	cat, _ := check.New()
	r, _ := cat.Lookup("snmp.default_community")
	migrate, ok := r.(interface {
		PreviousWaiverSubject(p *baseline.Posture, f assess.Finding) (kind string, path secret.Secret)
	})
	if !ok {
		t.Fatal("missing waiver migration")
	}
	prefix := "device:" + p.Device.Label() + "/"
	want := map[string]string{
		"snmp-community-ref:entry-1": "snmp-community:one",
		"snmp-community-ref:line-8":  "snmp-community:two",
		"snmp-community-ref:entry-3": "snmp-community:three",
	}
	for _, f := range a.Findings {
		sub := strings.TrimPrefix(f.Subject.String(), prefix)
		old, exists := want[sub]
		kind, path := migrate.PreviousWaiverSubject(p, f)
		if !exists || kind != "snmp-community" || path.Reveal() != prefix+old {
			t.Fatal("incorrect waiver mapping for a community")
		}
		delete(want, sub)
	}
	if len(want) != 0 {
		t.Fatal("missing expected community findings")
	}
}

func TestText(t *testing.T) {
	t.Parallel()
	rules, err := check.Text("comware", nil)
	if err != nil || len(rules) != 0 {
		t.Fatalf("empty pack: %v %v", rules, err)
	}
}

func TestSSHSourceEvidence(t *testing.T) {
	t.Parallel()
	p := posture()
	p.Lines = nil
	p.Services.SSH = baseline.Service{State: baseline.StateEnabled, Access: baseline.AccessUnrestricted, Line: 20, AccessLine: 12}
	a := run(t, p, full(t), "")
	for _, f := range a.Findings {
		if f.Rule == "service.ssh_acl" {
			if f.Actual != "unrestricted" || len(f.Evidence) != 2 || f.Evidence[0].Line != 12 || f.Evidence[1].Line != 20 {
				t.Fatalf("SSH evidence %+v", f)
			}
			return
		}
	}
	t.Fatal("unrestricted SSH listener passed")
}

func TestEffectiveNTPPerPeer(t *testing.T) {
	t.Parallel()
	p := posture()
	p.Time.Source, p.Time.SourceLine = "Vlan99", 6
	p.Time.NTP[0].Source = "Vlan10"
	const pol = "rules: {ntp.source: {params: {interface: Vlan10}}}"
	for _, global := range []string{"Vlan99", ""} {
		p.Time.Source = global
		var fs []assess.Finding
		for _, f := range run(t, p, full(t), pol).Findings {
			if f.Rule == "ntp.source" {
				fs = append(fs, f)
			}
		}
		if len(fs) != 1 || fs[0].Subject.Key() != p.Time.NTP[1].Host || fs[0].Evidence[0].Line != p.Time.NTP[1].Line {
			t.Fatalf("unexpected peer findings %+v", fs)
		}
		if global != "" && (fs[0].Actual != global || fs[0].Evidence[1].Line != p.Time.SourceLine) {
			t.Fatalf("lost inherited source evidence %+v", fs[0])
		}
	}
	p.Time.NTP[1].Source = "Vlan10"
	if slices.Contains(rules(run(t, p, full(t), pol)), "ntp.source") {
		t.Fatal("matching per-peer sources required a redundant global source")
	}
}

func TestFullPortEvidenceAndPrivateCommunity(t *testing.T) {
	t.Parallel()
	p := posture()
	p.Interfaces = nil
	for i := 1; i <= 12; i++ {
		p.Interfaces = append(p.Interfaces, baseline.Interface{
			Name: fmt.Sprintf("Gi1/0/%d", i), Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Line: i,
		})
	}
	p.Interfaces = append(p.Interfaces, baseline.Interface{Name: "Gi1/0/13", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Dot1x: true, Line: 13})
	const credential = "EXAMPLE-SECRET-TOKEN"
	p.SNMP.Communities = []baseline.Community{{Name: secret.New(credential), Line: 33, ACL: "2000"}}
	a := run(t, p, full(t), "rules: {snmp.default_community: {params: {forbidden: ["+credential+"]}}}")
	b, err := json.Marshal(a)
	if err != nil || strings.Contains(strings.ToLower(string(b)), strings.ToLower(credential)) {
		t.Fatal("assessment did not serialize safely")
	}
	ports, communities := 0, 0
	for _, f := range a.Findings {
		switch f.Rule {
		case "snmp.default_community":
			communities++
			if f.Subject.Key() != "line-33" {
				t.Fatalf("community subject %s", f.Subject)
			}
		case "nac.ports":
			ports++
			if f.Expected != "0" || f.Actual != "12" {
				t.Fatalf("expected and observed violating port counts: %q, %q", f.Expected, f.Actual)
			}
			if len(f.Fields) != 12 || len(f.Evidence) != 12 {
				t.Fatal("port list was truncated")
			}
			for i, iface := range p.Interfaces[:12] {
				if f.Fields[i].Value != iface.Name || f.Evidence[i].Line != iface.Line {
					t.Fatalf("lost port evidence at offset %d", i)
				}
			}
		}
	}
	if ports != 1 || communities != 1 {
		t.Fatalf("expected one aggregate/one community finding: %d/%d", ports, communities)
	}
}

func TestPolicyParameterSemantics(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		id, param string
		value     any
	}{
		{"ntp.servers", "order", "typo"},
		{"logging.hosts", "min", -1},
		{"clock.timezone", "offset", "UTC"},
		{"nac.dot1x", "deployment", "typo"},
		{"nac.ports", "exempt_vlans", []any{"5000"}},
		{"nac.ports", "exempt_interfaces", []any{"Gi1/0/["}},
		{"account.forbidden", "names", []string{"["}},
		{"ntp.servers", "servers", []any{}},
		{"logging.hosts", "endpoints", []string{}},
		{"snmp.trap_hosts", "servers", []string{" "}},
		{"aaa.servers", "servers", []any{"one.example", " ONE.EXAMPLE "}},
		{"snmp.default_community", "forbidden", []any{" "}},
		{"account.services", "forbidden", []string{}},
		{"nac.ports", "exempt_interfaces", []any{""}},
	} {
		err := check.ValidateParams(tt.id, map[string]any{tt.param: tt.value})
		if !errors.Is(err, check.ErrParam) || !strings.Contains(err.Error(), tt.id+"."+tt.param) {
			t.Fatalf("%s.%s should identify invalid value: %v", tt.id, tt.param, err)
		}
	}
}

func TestExplicitListClears(t *testing.T) {
	t.Parallel()
	for _, params := range []map[string]any{
		{"servers": []any{}, "endpoints": []string{"192.0.2.10"}},
		{"servers": []string{"192.0.2.10"}, "endpoints": []any{}},
	} {
		if err := check.ValidateParams("ntp.servers", params); err != nil {
			t.Fatal(err)
		}
	}
	if err := check.ValidateParams("nac.ports", map[string]any{"exempt_interfaces": []any{}}); err != nil {
		t.Fatal(err)
	}
}

func TestWiredPortPolicy(t *testing.T) {
	p := posture()
	p.Interfaces = []baseline.Interface{
		{Name: "GigabitEthernet1/0/1", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Shutdown: true, Line: 1},
		{Name: "Gi1/0/2", Kind: baseline.InterfacePhysical, Mode: baseline.PortHybrid, MACAuth: true, Line: 2},
		{Name: "Gi1/0/3", Kind: baseline.InterfacePhysical, Mode: baseline.PortTrunk, Description: "uplink", Line: 3},
		{Name: "Gi1/0/4", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Dot1x: true, MACAuth: true, Line: 4},
		{Name: "Gi1/0/5", Kind: baseline.InterfacePhysical, Mode: baseline.PortTrunk, Link: baseline.PortLink{Kind: baseline.LinkIRF}, Line: 5},
		{Name: "Gi1/0/6", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Dot1x: true, Control: baseline.ControlBypass, Line: 6},
		{Name: "Gi1/0/7", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Shutdown: true, Line: 7},
	}
	const pol = "rules: {nac.ports: {params: {exempt_interfaces: ['Gi1/0/[1]']}}}"
	failed := func() []string {
		var names []string
		for _, f := range run(t, p, full(t), pol).Findings {
			if f.Rule == "nac.ports" {
				for _, field := range f.Fields {
					names = append(names, field.Value)
				}
			}
		}
		return names
	}
	if got := failed(); !slices.Equal(got, []string{"Gi1/0/2", "Gi1/0/3", "Gi1/0/6", "Gi1/0/7"}) {
		t.Fatalf("failed ports %v", got)
	}
	p.NAC.Dot1x = false
	if got := failed(); !slices.Equal(got, []string{"Gi1/0/2", "Gi1/0/3", "Gi1/0/4", "Gi1/0/6", "Gi1/0/7"}) {
		t.Fatalf("global disabled reported ports %v", got)
	}
	p.NAC.Dot1x = true
	p.Interfaces[3].Dot1x, p.Interfaces[5].Dot1x = false, false
	if a := check.WiredPorts(p, assess.RulePolicy{}, nil); a.Reason != "no_dot1x_interface" || len(a.Ports) != 0 {
		t.Fatalf("MAC-only switch triggered inspection: %+v", a)
	}
}

func TestAggregateAuthentication(t *testing.T) {
	t.Parallel()
	p := posture()
	p.Interfaces = []baseline.Interface{
		{Name: "Bridge-Aggregation1", Kind: baseline.InterfaceAggregate, Mode: baseline.PortTrunk, Line: 2},
		{Name: "Gi1/0/1", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Aggregate: "BAGG1", Member: true, Line: 5},
		{Name: "Gi1/0/2", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Dot1x: true, Line: 6},
	}
	verify := func(state, reason string) {
		t.Helper()
		a := check.WiredPorts(p, assess.RulePolicy{}, nil)
		if len(a.Ports) != 2 || !slices.ContainsFunc(a.Ports, func(d baseline.PortDecision) bool {
			return d.Name == "Gi1/0/1" && d.State == state && d.Reason == reason
		}) {
			t.Fatalf("wanted %s/%s, got %+v", state, reason, a)
		}
	}
	verify(baseline.PortFail, "aggregate_unconfigured")
	p.Interfaces[0].Dot1x = true
	verify(baseline.PortUncertain, "aggregate_unknown")
	p.NAC.Aggregation = baseline.AuthOnGroup
	verify(baseline.PortPass, "dot1x_enabled")
	groupOnly := *p
	groupOnly.Interfaces = p.Interfaces[:2]
	if a := check.WiredPorts(&groupOnly, assess.RulePolicy{}, nil); len(a.Deployment.Interfaces) != 1 ||
		a.Deployment.Interfaces[0].Name != "Bridge-Aggregation1" || a.Deployment.LocalReadyPorts != 1 || len(a.Ports) != 1 || a.Ports[0].State != baseline.PortPass {
		t.Fatalf("aggregate as the only deployment trigger: %+v", a)
	}
	groupOnly.Interfaces = slices.Clone(groupOnly.Interfaces)
	groupOnly.Interfaces[0].Shutdown = true
	if a := check.WiredPorts(&groupOnly, assess.RulePolicy{}, nil); a.Deployment.LocalReadyPorts != 0 || a.Ports[0].State != baseline.PortPass {
		t.Fatalf("shutdown bundle has no ready member: %+v", a)
	}
	p.Interfaces[1].Aggregation = baseline.AuthOnMember
	verify(baseline.PortFail, "dot1x_missing")
	p.Interfaces[0].Aggregation = baseline.AuthNotSupported
	verify(baseline.PortFail, "aggregate_unsupported")
	rp := assess.RulePolicy{Params: map[string]any{"exempt_interfaces": []string{"BAGG1", "Gi1/0/2"}}}
	a := check.WiredPorts(p, rp, map[string]string{"exempt_interfaces": "lab"})
	d := a.Ports[0]
	if a.Reason != "no_required_ports" || d.State != baseline.PortExcluded || d.Enforcement != "" || d.Layer != "lab" || d.Match != "BAGG1" {
		t.Fatalf("group exclusion: %+v", a)
	}
	p.Interfaces = append(p.Interfaces, baseline.Interface{Name: "BAGG1", Kind: baseline.InterfaceAggregate, Mode: baseline.PortRouted, Line: 7})
	verify(baseline.PortUncertain, "duplicate_aggregate")
	slices.Reverse(p.Interfaces)
	verify(baseline.PortUncertain, "duplicate_aggregate")
}

func TestWiredVLANExclusion(t *testing.T) {
	t.Parallel()
	p := posture()
	p.Interfaces = []baseline.Interface{
		{Name: "Gi1/0/1", Kind: baseline.InterfacePhysical, Mode: baseline.PortTrunk, AccessVLAN: 100, Line: 4, AccessVLANLine: 5},
		{Name: "Gi1/0/2", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Dot1x: true, Line: 6},
	}
	rp := assess.RulePolicy{Params: map[string]any{"exempt_vlans": []string{"100"}}}
	port := func() baseline.PortDecision { return check.WiredPorts(p, rp, nil).Ports[0] }
	if got := port(); got.State != baseline.PortFail {
		t.Fatalf("dormant access VLAN on trunk: %+v", got)
	}
	p.Interfaces[0].Mode = baseline.PortAccess
	if got := port(); got.State != baseline.PortExcluded || got.DefaultVLAN || !slices.ContainsFunc(got.Evidence, func(r evidence.SourceRef) bool { return r.Line == 5 }) {
		t.Fatalf("configured access VLAN: %+v", got)
	}
	p.Interfaces[0].AccessVLANLine = 0
	if got := port(); got.State != baseline.PortExcluded || !got.DefaultVLAN {
		t.Fatalf("default access VLAN: %+v", got)
	}
}

func TestOnlyDependentChecksSkipOnMissingEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		dim       evidence.Dimension
		skip, run assess.RuleID
	}{
		{baseline.FacetAAACommandAuthorization, "aaa.command_authorization", "aaa.login_remote"},
		{baseline.FacetAAAAccounting, "aaa.accounting", "aaa.servers"},
		{baseline.FacetSNMPTrapHosts, "snmp.trap_hosts", "snmp.default_community"},
		{baseline.FacetLoggingSource, "logging.source", "logging.enabled"},
		{baseline.FacetNTPSource, "ntp.source", "ntp.servers"},
		{baseline.FacetNTPAuth, "ntp.auth", "ntp.servers"},
	} {
		for _, status := range []evidence.Status{evidence.StatusPartial, evidence.StatusUnsupported} {
			cov := full(t).With(tc.dim, status)
			rules := run(t, posture(), cov, "").Rules
			outcomes := make(map[assess.RuleID]assess.RuleOutcome, len(rules))
			for _, outcome := range rules {
				outcomes[outcome.Rule] = outcome
			}
			skipped := outcomes[tc.skip]
			if skipped.State != assess.RuleSkipped || !slices.Equal(skipped.Missing, []evidence.Dimension{tc.dim}) || outcomes[tc.run].State != assess.RuleRan {
				t.Errorf("%s %s: unexpected outcomes %+v / %+v", tc.dim, status, skipped, outcomes[tc.run])
			}
		}
	}
}
