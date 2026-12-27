package operator

import (
	"cmp"
	"context"
	"slices"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/report"
	op "github.com/gatework/netops/v2/operator"
)

type fleetPage struct {
	view  assessmentView
	total int
	links map[string]evidenceLink
}

// A sorted device contributes at most two runs per severity (open and
// waived). Keeping their counts bounds the cost of skipping a deep offset.
type riskSpan struct {
	first      riskRow
	begin, end int
}

func riskSpans(dst []riskSpan, rows []riskRow) []riskSpan {
	for i := 0; i < len(rows); {
		j := i + 1
		for j < len(rows) && rows[j].rank == rows[i].rank && rows[j].Open == rows[i].Open {
			j++
		}
		dst = append(dst, riskSpan{first: riskRow{Device: rows[i].Device, rank: rows[i].rank, Open: rows[i].Open}, begin: i, end: j})
		i = j
	}
	return dst
}

func selectSpans(spans []riskSpan, offset, limit int) map[string][]riskSpan {
	slices.SortFunc(spans, func(a, b riskSpan) int { return compareRisk(a.first, b.first) })
	selected := make(map[string][]riskSpan)
	for _, span := range spans {
		n := span.end - span.begin
		if offset >= n {
			offset -= n
			continue
		}
		span.begin += offset
		offset = 0
		span.end = min(span.end, span.begin+limit)
		key := span.first.Device
		selected[key] = append(selected[key], span)
		limit -= span.end - span.begin
		if limit == 0 {
			break
		}
	}
	return selected
}

func (r *assessmentRun) projectDevice(ctx context.Context, action string, d report.Device, checks []report.Check) (assessmentView, error) {
	one := *r
	one.current = report.Report{Checks: checks, Devices: []report.Device{d}}
	return one.project(ctx, action)
}

func (r *assessmentRun) scanFleet(ctx context.Context, root, action string) error {
	p := &fleetPage{links: make(map[string]evidenceLink)}
	limit := cmp.Or(r.Limit, defaultRows)
	var spans []riskSpan
	// The first page needs just one pass. Deeper risk pages retain counts,
	// never the skipped rows. Gaps follow report order and always stream.
	visit := func(d report.Device, checks []report.Check) error {
		v, err := r.projectDevice(ctx, action, d, checks)
		if err != nil {
			return err
		}
		p.view.Devices += v.Devices
		p.view.Open += v.Open
		p.view.Waived += v.Waived
		p.view.Gaps += v.Gaps
		switch {
		case action == "gaps":
			return p.takeGaps(d, checks, v.gaps, r.Offset, limit)
		case r.Offset == 0:
			p.takeFirstRisks(d, v.risks, limit)
		default:
			p.total += len(v.risks)
			spans = riskSpans(spans, v.risks)
		}
		return nil
	}
	archive, err := cli.VisitAssessment(ctx, root, r.Report, r.Environment, r.members, visit)
	if err != nil || r.Offset > p.total {
		return op.ErrArguments
	}
	r.reportDigest, r.partial = archive.Digest, archive.Partial
	if r.Offset != 0 && action == "findings" && r.Offset < p.total {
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
		p.links[rows[0].Device] = configurationLink("configuration", &d)
	}
	return nil
}
func (p *fleetPage) takeFirstRisks(d report.Device, rows []riskRow, limit int) {
	p.total += len(rows)
	if len(rows) > 0 && (len(p.view.risks) < limit || compareRisk(rows[0], p.view.risks[limit-1]) < 0) {
		p.links[rows[0].Device] = configurationLink("configuration", &d)
		p.view.risks = append(p.view.risks, rows[:min(limit, len(rows))]...)
		slices.SortFunc(p.view.risks, compareRisk)
		if len(p.view.risks) > limit {
			clear(p.view.risks[limit:])
			p.view.risks = p.view.risks[:limit]
		}
	}
}
func (r *assessmentRun) fillPage(ctx context.Context, root string, p *fleetPage, spans []riskSpan, limit int) error {
	selected := selectSpans(spans, r.Offset, limit)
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
			if span.end > len(v.risks) {
				return op.ErrArguments
			}
			p.view.risks = append(p.view.risks, v.risks[span.begin:span.end]...)
		}
		p.links[key] = configurationLink("configuration", &d)
		return nil
	})
	if err != nil || replay.Digest != r.reportDigest || len(p.view.risks) != min(limit, p.total-r.Offset) {
		return op.RevisionChanged()
	}
	slices.SortFunc(p.view.risks, compareRisk)
	return nil
}
