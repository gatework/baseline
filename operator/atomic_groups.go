package operator

import (
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

type groupSelection struct {
	checkedRules bool
	rule         string
}

func invalidGroup() error {
	return term.WithIssue(op.ErrArguments, term.Issue{Code: "invalid_arguments", Field: "group_ref", Reason: "invalid_value"})
}

// Bind drill-down to the same authorized manifest, device and rule. State
// and minimum severity are display filters and may change between pages
// only if the caller restarts at offset zero.
func (r *assessmentRun) groupID(by, key string) string {
	return string(evidence.NewHasher("baseline/group-ref/v1").String("environment", r.Environment).
		String("manifest", r.ReportRef).String("device", r.Device).String("rule", r.Rule).
		String("by", by).String("group", key).Sum())
}

func (r *assessmentRun) bindGroups(groups []issues.Group) {
	if r.ReportRef == "" {
		return
	}
	for i := range groups {
		g := &groups[i]
		g.Ref = r.groupID(g.By, g.Key)
	}
}

// A group key cannot grant access. Resolve it against the same validated
// report stream, including the unattributed bucket for device-level gaps.
func (r *assessmentRun) inGroup(d *report.Device, checks []report.Check) bool {
	if !r.group.checkedRules {
		r.group.checkedRules = true
		if r.groupID("rule", "unattributed") == r.GroupRef {
			r.group.rule = "unattributed"
		}
		for _, c := range checks {
			key, err := exportedRule(string(c.ID))
			if err == nil && (r.Rule == "" || r.Rule == key) && r.groupID("rule", key) == r.GroupRef {
				r.group.rule = key
				break
			}
		}
	}
	if r.group.rule != "" {
		return true
	}
	key := deviceKey(d.Device)
	for _, by := range []string{"device", "site", "platform"} {
		if r.groupID(by, issues.DeviceGroup(by, true, r.Environment, key, d)) == r.GroupRef {
			return true
		}
	}
	return false
}
