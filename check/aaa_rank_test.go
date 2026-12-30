package check_test

import (
	"slices"
	"testing"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
)

func TestAAASharedRank(t *testing.T) {
	t.Parallel()
	cat, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	rule, _ := cat.Lookup("aaa.server_rank")
	scope := rule.(interface {
		VisitObjects(p *baseline.Posture, policy assess.RulePolicy, visit func(path assess.Subject, line int, skip string))
	})
	primary := baseline.Server{Host: "192.0.2.1", Rank: baseline.RankPrimary}
	secondary := baseline.Server{Host: "192.0.2.2", Rank: baseline.RankSecondary}
	ordered := baseline.Server{Host: "192.0.2.3", Rank: baseline.RankOrdered}
	authPrimary, authSecondary, acctSecondary := primary, secondary, secondary
	authPrimary.Function, authSecondary.Function, acctSecondary.Function = "authentication", "authentication", "accounting"
	for _, tt := range []struct {
		name            string
		servers         []baseline.Server
		objects, failed []string
	}{
		{"shared primary", []baseline.Server{primary, secondary}, []string{"shared"}, nil},
		{"missing shared primary", []baseline.Server{secondary, secondary}, []string{"shared"}, []string{"shared"}},
		{"ordered only", []baseline.Server{ordered, ordered}, nil, nil},
		{"order does not imply primary", []baseline.Server{ordered, secondary}, []string{"shared"}, []string{"shared"}},
		{"mixed shared primary", []baseline.Server{primary, authSecondary, acctSecondary}, []string{"authentication", "accounting"}, nil},
		{"mixed shared secondary", []baseline.Server{secondary, authPrimary}, []string{"authentication"}, nil},
		{"isolated functions", []baseline.Server{authPrimary, acctSecondary}, []string{"authentication", "accounting"}, []string{"accounting"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := posture()
			p.AAA.Groups[0].Servers = tt.servers
			var objects, failed []string
			paths := map[string]string{}
			scope.VisitObjects(p, assess.RulePolicy{}, func(s assess.Subject, _ int, _ string) {
				objects = append(objects, s.Key())
				key, _ := s.MarshalText()
				paths[s.Key()] = string(key)
			})
			for _, f := range run(t, p, full(t), "").Findings {
				if f.Rule != "aaa.server_rank" {
					continue
				}
				if len(f.Fields) != 2 || f.Fields[0].Key != "function" || f.Fields[1].Key != "object_key" || f.Fields[1].Value != paths[f.Fields[0].Value] {
					t.Fatalf("rank finding did not match its scope: %+v", f.Fields)
				}
				failed = append(failed, f.Fields[0].Value)
			}
			if !slices.Equal(objects, tt.objects) || !slices.Equal(failed, tt.failed) {
				t.Fatalf("objects %v, failures %v, want %v and %v", objects, failed, tt.objects, tt.failed)
			}
		})
	}
}
