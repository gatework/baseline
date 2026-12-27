package baseline_test

import (
	"slices"
	"testing"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
)

func TestAAAGroupIdentityAndOrdering(t *testing.T) {
	t.Parallel()
	p := &baseline.Posture{AAA: baseline.AAA{
		Groups: []baseline.ServerGroup{
			{Name: "ops", Protocol: "radius", Servers: []baseline.Server{{Host: "192.0.2.99"}}},
			{Name: "ops", Protocol: "tacacs", Servers: []baseline.Server{
				{Host: "192.0.2.2", Rank: baseline.RankSecondary}, {Host: "192.0.2.1", Rank: baseline.RankPrimary},
			}},
			{Name: "backup", Protocol: "radius", Servers: []baseline.Server{
				{Host: "192.0.2.3", Rank: baseline.RankPrimary}, {Host: "192.0.2.2", Rank: baseline.RankSecondary},
			}},
		},
	}}
	if _, ok := p.AAA.Group("ops"); ok {
		t.Error("unqualified name selected an ambiguous group")
	}
	methods := baseline.MethodList{
		{Kind: baseline.MethodGroup, Group: "ops", Protocol: "tacacs"},
		{Kind: baseline.MethodGroup, Group: "backup", Protocol: "radius"},
	}
	if got, ok := p.AAA.ServerHosts(methods, "authentication"); !ok || !slices.Equal(got, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}) {
		t.Fatalf("incorrect effective AAA order: %v, %v", got, ok)
	}
	p.AAA.Default = "login"
	p.AAA.Sets = []baseline.MethodSet{{Name: "login", Login: methods, Line: 8}}
	for _, ref := range []baseline.Method{
		{Kind: baseline.MethodGroup, Group: "backup", Protocol: "tacacs"},
		{Kind: baseline.MethodGroup, Group: "ops"},
		{Kind: baseline.MethodGroup, Group: "missing"},
	} {
		methods[1] = ref
		if got, ok := p.AAA.ServerHosts(methods, "authentication"); ok || len(got) != 0 {
			t.Errorf("unresolved method %v used a partial path: %v", ref, got)
		}
		ex := baseline.NewTally("sw", "ios", baseline.FacetAAA, baseline.FacetManagementPaths).Result(p)
		if ex.Coverage.Status(baseline.FacetManagementPaths) != evidence.StatusPartial || len(ex.Issues) != 1 ||
			ex.Issues[0].Code != "unresolved_aaa_path" || ex.Issues[0].Source.Line != 8 {
			t.Fatalf("missing path diagnostic: %+v", ex.Issues)
		}
	}
}
