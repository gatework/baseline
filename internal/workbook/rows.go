package workbook

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/baseline/report"
)

func writeOverview(ctx context.Context, s *sheet, rep report.Report) error {
	for _, d := range rep.Devices {
		h := d.Health(rep.Checks)
		open := 0
		for _, r := range d.Results {
			if r.Open() {
				open++
			}
		}
		row := append(deviceCells(d), h.Status(), s.rate(h), h.Passed, h.Failed, h.Waived, h.Unsupported, h.Disabled, h.Errors,
			h.MissingEvidence, h.PartialFailures, open, len(d.Results)-open, d.Error, d.FailureReason(), strings.Join(d.ExpiredWaivers, ", "), strings.Join(d.Layers, ", "))
		if err := s.appendRow(ctx, row); err != nil {
			return err
		}
	}
	return nil
}

func writeSummary(ctx context.Context, s *sheet, rep report.Report) error {
	for _, summary := range rep.ByCheck() {
		counts, check := summary.Counts, summary.Check
		score := report.Health{Passed: counts[report.StatusPass], Failed: counts[report.StatusFail]}
		row := []any{report.Topic(check.ID), string(check.ID), check.Title, string(check.Category), check.Severity.String(),
			len(rep.Devices), score.Passed, score.Failed, counts[report.StatusWaived], counts[report.StatusUnsupported] + counts[report.StatusNotApplicable] + counts[report.StatusIncomplete],
			counts[report.StatusDisabled], counts[report.StatusError], counts[report.StatusIncomplete], summary.PartialFailures, s.rate(score)}
		if err := s.appendRow(ctx, row); err != nil {
			return err
		}
	}
	return nil
}

func writeChecks(ctx context.Context, s *sheet, rep report.Report) error {
	for _, d := range rep.Devices {
		statuses := d.CheckStatuses(rep.Checks)
		outcomes := make(map[assess.RuleID]assess.RuleOutcome, len(d.Rules))
		for _, o := range d.Rules {
			outcomes[o.Rule] = o
		}
		row := slices.Grow(deviceCells(d), len(s.layout.columns)-len(deviceColumns))
		for _, check := range rep.Checks {
			status, outcome := statuses[check.ID], outcomes[check.ID]
			reason := d.RuleReason(outcome)
			if status == report.StatusError {
				reason = cmp.Or(d.FailureReason(), reason)
			}
			row = append(row[:len(deviceColumns)], report.Topic(check.ID), string(check.ID), check.Title, string(check.Category), check.Severity.String(),
				check.EffectiveSeverity(d).String(), status.Chinese(), string(status), reason, joinDimensions(outcome.Missing))
			if err := s.appendRow(ctx, row); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeFindings(ctx context.Context, s *sheet, rep report.Report) error {
	for _, d := range rep.Devices {
		row := slices.Grow(deviceCells(d), len(s.layout.columns)-len(deviceColumns))
		for _, result := range d.Results {
			f := result.Finding
			status := openFinding
			var waiver report.Waiver
			if result.Waiver != nil {
				status, waiver = waivedFinding, *result.Waiver
			}
			var fix string
			if f.Remediation != nil {
				fix = f.Remediation.Summary
			}
			row = append(row[:len(deviceColumns)], report.Topic(f.Rule), string(f.Rule), f.Title, string(f.Category), f.Severity.String(), status,
				f.Subject.String(), f.Detail, f.Expected, f.Actual, evidenceLines(f.Evidence), fix,
				waiver.ID, waiver.Reason, waiver.Owner, waiver.Expires, findingFields(f.Fields), strings.Join(f.Verify, "\n"),
				strings.Join(f.References, "\n"))
			if err := s.appendRow(ctx, row); err != nil {
				return err
			}
		}
	}
	return nil
}

func deviceCells(d report.Device) []any {
	dev := d.Device
	var addr string
	if dev.Mgmt.IsValid() {
		addr = dev.Mgmt.String()
	}
	labels := make([]string, 0, len(dev.Labels))
	for _, key := range slices.Sorted(maps.Keys(dev.Labels)) {
		labels = append(labels, key+"="+dev.Labels[key])
	}
	return []any{dev.Name, addr, dev.Site, dev.Role, cmp.Or(d.Vendor, dev.Vendor), dev.ID, strings.Join(labels, ", ")}
}

func joinDimensions(dims []evidence.Dimension) string {
	names := make([]string, len(dims))
	for i, dim := range dims {
		names[i] = string(dim)
	}
	return strings.Join(names, ", ")
}

func evidenceLines(refs []evidence.SourceRef) any {
	if len(refs) == 1 && refs[0].Line > 0 {
		return refs[0].Line
	}
	var lines []string
	for _, ref := range refs {
		if ref.Line > 0 {
			lines = append(lines, strconv.Itoa(ref.Line))
		}
	}
	return strings.Join(lines, ", ")
}

func findingFields(fields []evidence.Field) string {
	values := make([]string, len(fields))
	for i, f := range fields {
		values[i] = f.Key + "=" + f.Value
	}
	return strings.Join(values, "\n")
}
