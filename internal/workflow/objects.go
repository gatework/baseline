package workflow

import (
	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

// scopedRule enumerates exactly which members participated. The checked
// findings and their resolved waivers are the source of failure verdicts.
type scopedRule interface {
	VisitObjects(p *baseline.Posture, policy assess.RulePolicy, visit func(path assess.Subject, line int, skip string))
}

func (r *Runner) recordObjects(d *report.Device, p *baseline.Posture, policy assess.Policy) {
	byRule := make(map[assess.RuleID][]int)
	for i := range d.Results {
		id := d.Results[i].Finding.Rule
		byRule[id] = append(byRule[id], i)
	}
	// Reuse only the temporary index. Each rule owns its output slice, even
	// when other rules name the same interfaces, accounts or services.
	var scope objectScope
	visit := scope.visit
	for _, result := range d.Rules {
		if result.State != assess.RuleRan {
			continue
		}
		rule, _ := r.catalog.Lookup(result.Rule)
		scoped, ok := rule.(scopedRule)
		if !ok {
			continue
		}
		if d.Objects == nil {
			d.Objects = make(map[assess.RuleID][]report.Object)
		}
		scope.objects = []report.Object{}
		clear(scope.index)
		scoped.VisitObjects(p, policy.Rules[result.Rule], visit)
		for _, i := range byRule[result.Rule] {
			finding := &d.Results[i]
			if !scope.markFinding(finding) {
				// A finding without a matching member means the scope is incomplete.
				scope.objects = append(scope.objects, report.Object{
					Subject: report.FindingObjectKey(finding.Finding),
					Status:  report.StatusIncomplete,
					Reason:  "unmatched_finding",
				})
			}
		}
		d.Objects[result.Rule] = scope.objects
	}
}

type objectScope struct {
	objects []report.Object
	index   map[string]int
}

func (s *objectScope) visit(path assess.Subject, line int, skip string) {
	text, _ := path.MarshalText()
	subject := string(text)
	if i, duplicate := s.index[subject]; duplicate {
		s.objects[i].Status, s.objects[i].Reason = report.StatusIncomplete, "duplicate_object"
		return
	}
	o := report.Object{Subject: subject, Line: line, Status: report.StatusPass}
	if skip == "peer_unverified" {
		o.Status, o.Reason = report.StatusIncomplete, skip
	} else if skip != "" {
		o.Status, o.Reason = report.StatusNotApplicable, skip
	} else if path.Key() == "" {
		o.Status, o.Reason = report.StatusIncomplete, "missing_identity"
	}
	if s.index == nil {
		s.index = make(map[string]int)
	}
	s.index[subject] = len(s.objects)
	s.objects = append(s.objects, o)
}

func (s *objectScope) markFinding(result *report.Result) bool {
	matched := true
	for _, part := range result.Deviations() {
		i, ok := s.index[part.ObjectKey]
		if !ok {
			matched = false
			continue
		}
		if s.objects[i].Status == report.StatusIncomplete {
			continue
		}
		if result.Open() {
			s.objects[i].Status = report.StatusFail
		} else if s.objects[i].Status != report.StatusFail {
			s.objects[i].Status = report.StatusWaived
		}
	}
	return matched
}
