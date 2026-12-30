package operator

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	op "github.com/gatework/netops/v2/operator"
)

type fleetPage struct {
	at    time.Time
	view  assessmentView
	total int
	links map[string]evidenceLink
}

func (r *assessmentRun) projectDevice(ctx context.Context, action string, d report.Device, checks []report.Check) (assessmentView, error) {
	one := *r
	one.current = report.Report{Checks: checks, Devices: []report.Device{d}}
	return one.project(ctx, action)
}

func (r *assessmentRun) scanFleet(ctx context.Context, root, action string) error {
	p := &fleetPage{at: r.decisionTime(), links: make(map[string]evidenceLink)}
	limit := cmp.Or(r.Limit, defaultRows)
	var spans []issues.RiskSpan
	var groups *issues.Breakdown
	if r.GroupBy != "" {
		groups = issues.NewBreakdown(r.GroupBy, true)
	}
	p.view.Coverage = new(issues.Coverage)
	// The first page needs just one pass. Deeper risk pages retain counts,
	// never the skipped rows. Gaps follow report order and always stream.
	visit := func(d report.Device, checks []report.Check) error {
		if r.GroupRef != "" && !r.inGroup(&d, checks) {
			return nil
		}
		v, err := r.projectDevice(ctx, action, d, checks)
		if err != nil {
			return err
		}
		p.view.Devices += v.Devices
		p.view.Open += v.Open
		p.view.Waived += v.Waived
		p.view.Gaps += v.Gaps
		pv := issues.Projection{States: v.states, Gaps: v.gaps}
		p.view.Coverage.Count(&d, pv, p.at, true)
		if groups != nil {
			groups.Add(r.Environment, &d, pv, v.risks)
			if len(v.risks) > 0 {
				p.links[v.risks[0].Device] = reportLink(&d, p.at)
			}
			return nil
		}
		switch {
		case action == "gaps":
			return p.takeGaps(d, checks, v.gaps, r.Offset, limit)
		case r.Offset == 0:
			p.takeFirstRisks(d, v.risks, limit)
		default:
			p.total += len(v.risks)
			spans = issues.RiskSpans(spans, v.risks)
		}
		return nil
	}
	archive, err := cli.VisitAssessment(ctx, root, r.Report, r.Environment, r.members, visit)
	if groups != nil {
		rows := groups.Rows()
		p.total = len(rows)
		start := min(r.Offset, p.total)
		p.view.groups = rows[start : start+min(limit, p.total-start)]
	}
	if err != nil {
		return op.ErrArguments
	}
	if r.GroupRef != "" && p.view.Devices == 0 {
		return invalidGroup()
	}
	r.reportDigest, r.partial = archive.Digest, archive.Partial
	if groups == nil && r.Offset != 0 && action == "findings" && r.Offset < p.total {
		if err := r.fillPage(ctx, root, p, spans, limit); err != nil {
			return err
		}
	}
	r.fleet = p
	return ctx.Err()
}

func (p *fleetPage) takeGaps(d report.Device, checks []report.Check, gaps []gapRow, offset, limit int) error {
	lo := max(0, offset-p.total)
	hi := min(len(gaps), offset+limit-p.total)
	p.total += len(gaps)
	if lo < hi {
		rows := gaps[lo:hi]
		if err := describeGaps(rows, &d, checks); err != nil {
			return err
		}
		p.view.gaps = append(p.view.gaps, rows...)
		p.links[rows[0].Device] = reportLink(&d, p.at)
	}
	return nil
}
func (p *fleetPage) takeFirstRisks(d report.Device, rows []riskRow, limit int) {
	p.total += len(rows)
	if len(rows) > 0 && (len(p.view.risks) < limit || issues.CompareRisk(rows[0], p.view.risks[limit-1]) < 0) {
		p.links[rows[0].Device] = reportLink(&d, p.at)
		p.view.risks = append(p.view.risks, rows[:min(limit, len(rows))]...)
		slices.SortFunc(p.view.risks, issues.CompareRisk)
		if len(p.view.risks) > limit {
			clear(p.view.risks[limit:])
			p.view.risks = p.view.risks[:limit]
		}
	}
}
func (r *assessmentRun) fillPage(ctx context.Context, root string, p *fleetPage, spans []issues.RiskSpan, limit int) error {
	selected := issues.SelectSpans(spans, r.Offset, limit)
	replay, err := cli.VisitAssessment(ctx, root, r.Report, r.Environment, r.members, func(d report.Device, checks []report.Check) error {
		key := deviceKey(d.Device)
		ranges := selected[key]
		if len(ranges) == 0 {
			return nil
		}
		v, err := r.projectDevice(ctx, "findings", d, checks)
		if err != nil {
			return err
		}
		for _, span := range ranges {
			if span.End > len(v.risks) {
				return op.ErrArguments
			}
			p.view.risks = append(p.view.risks, v.risks[span.Begin:span.End]...)
		}
		p.links[key] = reportLink(&d, p.at)
		return nil
	})
	if err != nil || replay.Digest != r.reportDigest || len(p.view.risks) != min(limit, p.total-r.Offset) {
		return op.RevisionChanged()
	}
	slices.SortFunc(p.view.risks, issues.CompareRisk)
	return nil
}
