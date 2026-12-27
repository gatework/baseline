package check_test

import (
	"slices"
	"testing"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/baseline"
)

func TestCommandListsOverrideLogin(t *testing.T) {
	t.Parallel()
	p := posture()
	p.AAA.Sets = append(p.AAA.Sets, baseline.MethodSet{
		Name: "restricted", Commands: baseline.MethodList{{Kind: baseline.MethodNone}},
		CommandAccounting: baseline.MethodList{{Kind: baseline.MethodLocal}}, Line: 33,
	})
	p.Lines[1].CommandAuthorizationSet = "restricted"
	p.Lines[1].CommandAccountingSet = "restricted"
	got := rules(run(t, p, full(t), ""))
	want := []assess.RuleID{"aaa.accounting", "aaa.command_authorization", "aaa.login_fallback"}
	if !slices.Equal(got, want) {
		t.Fatalf("explicit unsafe command lists: got %v, want %v", got, want)
	}
	p.AAA.Sets[0].Commands, p.AAA.Sets[1].Commands = p.AAA.Sets[1].Commands, p.AAA.Sets[0].Commands
	p.AAA.Sets[0].CommandAccounting, p.AAA.Sets[1].CommandAccounting = p.AAA.Sets[1].CommandAccounting, p.AAA.Sets[0].CommandAccounting
	if got := rules(run(t, p, full(t), "")); len(got) != 0 {
		t.Errorf("unused defaults produced findings: %v", got)
	}
}

func TestAAAOrderAndIndependentKeyFindings(t *testing.T) {
	t.Parallel()
	p := posture()
	p.AAA.Groups[0].Servers = []baseline.Server{
		{Host: "192.0.2.1", Rank: baseline.RankPrimary, Line: 3},
		{Host: "192.0.2.2", Rank: baseline.RankSecondary, Keyed: true, Line: 4},
	}
	p.AAA.Groups = append(p.AAA.Groups, baseline.ServerGroup{Name: "backup", Protocol: "radius", Servers: []baseline.Server{
		{Host: "192.0.2.3", Rank: baseline.RankPrimary, Keyed: true, Line: 5},
	}})
	p.AAA.Sets[0].Login = baseline.MethodList{
		{Kind: baseline.MethodGroup, Group: "tac", Protocol: "tacacs"},
		{Kind: baseline.MethodGroup, Group: "backup", Protocol: "radius"},
		{Kind: baseline.MethodLocal},
	}
	second := p.AAA.Sets[0]
	second.Name = "second"
	p.AAA.Sets = append(p.AAA.Sets, second)
	vty := p.Lines[1]
	vty.MethodSet, vty.Range = second.Name, "5 9"
	p.Lines = append(p.Lines, vty)
	a := run(t, p, full(t), "rules: {aaa.servers: {params: {servers: [192.0.2.1, 192.0.2.2, 192.0.2.3]}}}")
	if got := rules(a); !slices.Equal(got, []assess.RuleID{"aaa.server_key"}) ||
		len(a.Findings) != 2 || a.Findings[0].Subject.Key() == a.Findings[1].Subject.Key() {
		t.Fatalf("expected two independent key findings: %+v", a.Findings)
	}
}
