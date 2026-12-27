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
	byRule := make(map[assess.RuleID][]report.Result)
	for _, result := range d.Results {
		id := result.Finding.Rule
		byRule[id] = append(byRule[id], result)
	}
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
		d.Objects[result.Rule] = scopeMembers(scoped, p, policy.Rules[result.Rule], byRule[result.Rule])
	}
}

func scopeMembers(rule scopedRule, p *baseline.Posture, policy assess.RulePolicy, results []report.Result) []report.Object {
	objects := []report.Object{}
	index := make(map[string]int)
	rule.VisitObjects(p, policy, func(path assess.Subject, line int, skip string) {
		text, _ := path.MarshalText()
		subject := string(text)
		if i, duplicate := index[subject]; duplicate {
			objects[i].Status, objects[i].Reason = report.StatusIncomplete, "duplicate_object"
			return
		}
		o := report.Object{Subject: subject, Line: line, Status: report.StatusPass}
		if skip != "" {
			o.Status, o.Reason = report.StatusNotApplicable, skip
		} else if path.Key() == "" {
			o.Status, o.Reason = report.StatusIncomplete, "missing_identity"
		}
		index[subject] = len(objects)
		objects = append(objects, o)
	})
	for _, result := range results {
		if !markFinding(objects, index, result) {
			// A finding without a matching member means the scope is incomplete.
			objects = append(objects, report.Object{Subject: result.Finding.Subject.ObjectKey("device"), Status: report.StatusIncomplete, Reason: "unmatched_finding"})
		}
	}
	return objects
}

func markFinding(objects []report.Object, index map[string]int, result report.Result) bool {
	matched := false
	mark := func(subject string) {
		i, ok := index[subject]
		if !ok {
			return
		}
		matched = true
		if objects[i].Status == report.StatusIncomplete {
			return
		}
		if result.Open() {
			objects[i].Status = report.StatusFail
		} else if objects[i].Status != report.StatusFail {
			objects[i].Status = report.StatusWaived
		}
	}
	mark(result.Finding.Subject.ObjectKey("device"))
	for _, field := range result.Finding.Fields {
		if field.Key == "interface" || field.Key == "binding" {
			mark(report.ObjectKey(field.Key, field.Value))
		}
	}
	return matched
}
