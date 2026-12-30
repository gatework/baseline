// Package issues projects the same verified report into CLI and operator views.
// It performs no device or filesystem access.
package issues

import (
	"context"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
)

// RuleState summarizes a check without expanding its objects.
type RuleState struct {
	Rule     string
	Severity string
	Status   report.Status
	Complete bool
	Objects  int
}

// Projection contains device totals, independent coverage gaps and optional rule states.
type Projection struct {
	Open, Waived int
	Gaps         []Gap
	States       []RuleState
}

// Query controls how a validated report is projected. When Names is provided,
// only these rules are shown, under their caller-approved names. With neither
// List nor Visit set the query counts deviations without computing their hashes.
// List avoids allocating per-row diagnostic closures. Visit is for a caller
// that needs details on selected rows only. Do not retain lazy functions.
type Query struct {
	Names         map[assess.RuleID]string
	IncludeStates bool
	List          func(Risk, report.Deviation)
	Visit         func(Risk, report.Deviation, func() Diagnosis)
}

// Project streams local findings in report order and returns described gaps.
// Raw deviations and lazy diagnoses are for the current callback only.
// Callers must not expose raw deviations or local rule names to AI clients.
func Project(ctx context.Context, env string, d *report.Device, checks []report.Check, at time.Time, visit func(Risk, report.Deviation, func() Diagnosis)) ([]Gap, error) {
	v, err := (Query{Visit: visit}).Project(ctx, env, d, checks, at)
	if err != nil || len(v.Gaps) == 0 {
		return nil, err
	}
	byName := make(map[string]report.Check, len(checks))
	for _, c := range checks {
		byName[string(c.ID)] = c
	}
	DescribeGaps(v.Gaps, d, byName)
	return v.Gaps, ctx.Err()
}

type deviceView struct {
	d             *report.Device
	key, ref, env string
	unavailable   bool
}

// Project visits one device. DescribeGaps can be deferred until after paging.
func (q Query) Project(ctx context.Context, env string, d *report.Device, checks []report.Check, at time.Time) (Projection, error) {
	if err := ctx.Err(); err != nil {
		return Projection{}, err
	}
	key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
	dv := deviceView{d: d, key: key, ref: EvidenceID(d.Source, key), env: env}
	var v Projection
	dv.unavailable = d.Error != "" || d.Source.Incomplete() || dv.ref == "" || d.Source.CapturedAt.IsZero() || d.Source.CapturedAt.After(at)
	if dv.unavailable {
		code := "evidence_incomplete"
		if d.Source.Stale {
			code = "stale_evidence"
		}
		v.gap(key, "", "", code, "select_verified_configuration")
	}
	// Keep pointers into immutable input rather than copying findings.
	results := make(map[assess.RuleID][]*report.Result)
	for i := range d.Results {
		r := &d.Results[i]
		results[r.Finding.Rule] = append(results[r.Finding.Rule], r)
	}
	status := d.CheckStatuses(checks)
	for i := range checks {
		if err := ctx.Err(); err != nil {
			return Projection{}, err
		}
		c := &checks[i]
		name := string(c.ID)
		if q.Names != nil {
			var selected bool
			if name, selected = q.Names[c.ID]; !selected {
				continue
			}
		}
		if err := dv.addRule(ctx, &v, q, c, name, status[c.ID], results[c.ID]); err != nil {
			return Projection{}, err
		}
	}
	return v, ctx.Err()
}

func (v *Projection) gap(key, rule, obj, reason, next string) {
	v.Gaps = append(v.Gaps, Gap{Device: key, Rule: rule, Object: obj, Code: reason, Next: next})
}

func (dv deviceView) addRule(ctx context.Context, v *Projection, q Query, c *report.Check, rule string, st report.Status, results []*report.Result) error {
	d := dv.d
	objects, _ := d.ObjectsFor(c.ID)
	incomplete := dv.unavailable || st == report.StatusError || st == report.StatusIncomplete || st == report.StatusUnsupported ||
		st != report.StatusDisabled && st != report.StatusNotApplicable && d.RuleIncomplete(c.ID)
	count := len(v.Gaps)
	var lines map[string]int
	if len(results) > 0 && (q.List != nil || q.Visit != nil) {
		lines = make(map[string]int, len(objects))
	}
	for _, obj := range objects {
		if lines != nil && obj.Line > 0 {
			lines[obj.Subject] = obj.Line
		}
		if obj.Status == report.StatusIncomplete {
			incomplete = true
			v.gap(dv.key, rule, ObjectID(dv.env, dv.key, obj.Subject), "object_unverified", "review_object_coverage")
		}
	}
	if incomplete && !dv.unavailable && st != report.StatusUnsupported && len(v.Gaps) == count {
		v.gap(dv.key, rule, "", "incomplete_coverage", "review_rule_coverage")
	}
	severity := c.EffectiveSeverity(*d)
	if q.IncludeStates {
		v.States = append(v.States, RuleState{rule, severity.String(), st, !incomplete, len(objects)})
	}
	if len(results) == 0 {
		return nil
	}
	row := Risk{Device: dv.key, Rule: rule, Severity: severity.String(), Evidence: dv.ref, Rank: severity}
	return dv.emit(ctx, v, q, c, row, results, lines, !incomplete)
}

func (dv deviceView) emit(ctx context.Context, v *Projection, q Query, c *report.Check, row Risk, results []*report.Result, lines map[string]int, complete bool) error {
	for _, issue := range groupedFindings(results) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if issue.open {
			v.Open++
		} else {
			v.Waived++
		}
		if q.Visit == nil && q.List == nil {
			continue
		}
		part := issue.part
		row.Object = ObjectID(dv.env, dv.key, part.ObjectKey)
		row.Finding = FindingID(row.Object, c.ID, part)
		row.Open = issue.open
		row.Code = ReasonCode(c.ID, part)
		row.Line = lines[part.ObjectKey]
		if row.Line == 0 && len(issue.refs) > 0 {
			row.Line = max(0, issue.refs[0].Line)
		}
		if q.List != nil {
			q.List(row, part)
		}
		if q.Visit != nil {
			issue.visit(q, row, dv.d, c, complete)
		}
	}
	return nil
}

// Keep the closure and the state it captures off the common list-only path.
func (g findingGroup) visit(q Query, row Risk, d *report.Device, c *report.Check, complete bool) {
	q.Visit(row, g.part, func() Diagnosis { return g.detail(row, *d, *c, complete) })
}
