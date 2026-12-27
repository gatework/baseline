package cli

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"maps"
	"os"
	"slices"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/report"
)

// Archived checks can precede or follow the device array. Filter both against
// the operator's requested IDs, then validate those IDs against the archive.
func readRecheckReport(ctx context.Context, path string, sel device.Selector, ids []assess.RuleID, scope *reportBinding) (report.Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return report.Report{}, runError(err)
	}
	defer f.Close()
	return decodeRecheckReport(ctx, f, sel, ids, scope)
}

// The same strict decoder is used by review, explanation and planning.
// Recheck projects one device at a time. Unknown fields still participate in
// duplicate-name checks even when their contents are not retained.
const maxReportBytes = 32 << 20

func readReport(path string) (report.Report, error) {
	return openReport(path, &reportBinding{historical: true})
}

func openReport(path string, b *reportBinding) (report.Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return report.Report{}, runError(err)
	}
	defer f.Close()
	return decodeReport(f, b)
}

func decodeReport(input io.Reader, b *reportBinding, opts ...jsonv2.Options) (report.Report, error) {
	var doc struct {
		Schema        string        `json:"schema"`
		Operation     string        `json:"operation"`
		ResultVersion int           `json:"result_version"`
		Status        string        `json:"status"`
		Result        report.Report `json:"result"`
	}
	limited := &io.LimitedReader{R: input, N: maxReportBytes + 1}
	if err := jsonv2.UnmarshalRead(limited, &doc, opts...); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return report.Report{}, err
		}
		if _, ok := term.IssueOf(err); ok {
			return report.Report{}, err
		}
		return report.Report{}, rejectedReport("invalid_report_schema", errReport)
	}
	if limited.N == 0 || !supportedReport(doc.Schema, doc.Operation, doc.ResultVersion, doc.Result.SchemaVersion) || len(doc.Result.Checks) == 0 || (!b.historical && doc.Result.SchemaVersion != report.SchemaVersion) {
		return report.Report{}, rejectedReport("invalid_report_schema", errReport)
	}
	switch doc.Status {
	case "ok", "findings":
	case "partial":
		b.partial = true
	default:
		return report.Report{}, rejectedReport("invalid_report_status", errReport)
	}
	known := make(map[assess.RuleID]bool, len(doc.Result.Checks))
	for _, c := range doc.Result.Checks {
		if c.ID == "" || known[c.ID] {
			return report.Report{}, rejectedReport("invalid_report_checks", errReport)
		}
		known[c.ID] = true
	}
	seen := make(map[string]bool, len(doc.Result.Devices))
	for _, d := range doc.Result.Devices {
		if d.Device.ID == "" || seen[d.Device.ID] {
			return report.Report{}, rejectedReport("invalid_report_device", errReport)
		}
		seen[d.Device.ID] = true
		for _, r := range d.Results {
			if !known[r.Finding.Rule] {
				return report.Report{}, rejectedReport("report_check_missing", errRecheckScope)
			}
		}
	}
	return doc.Result, nil
}

func decodeRecheckReport(ctx context.Context, input io.Reader, sel device.Selector, ids []assess.RuleID, scope *reportBinding) (report.Report, error) {
	if err := ctx.Err(); err != nil {
		return report.Report{}, err
	}
	wanted := make(map[assess.RuleID]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	rows := jsonv2.UnmarshalFromFunc(func(dec *jsontext.Decoder, devices *[]report.Device) error {
		start, err := dec.ReadToken()
		if err != nil {
			return err
		}
		if start.Kind() != '[' {
			return rejectedReport("invalid_report_schema", errReport)
		}
		seen := map[string]bool{}
		for dec.PeekKind() != ']' {
			if err := ctx.Err(); err != nil {
				return err
			}
			var row archivedReviewDevice
			if err := jsonv2.UnmarshalDecode(dec, &row); err != nil {
				return err
			}
			if row.Device.ID == "" || seen[row.Device.ID] {
				return rejectedReport("invalid_report_device", errReport)
			}
			seen[row.Device.ID] = true
			selected := sel.Match(row.Device)
			if err := scope.checkRow(row.Device, row.Source.Environment, selected); err != nil {
				return err
			}
			if selected {
				*devices = append(*devices, row.review(wanted))
			}
		}
		_, err = dec.ReadToken()
		return err
	})
	out, err := decodeReport(input, scope, jsonv2.WithUnmarshalers(rows))
	if err != nil {
		return report.Report{}, err
	}
	if err := scope.validate(&out); err != nil {
		return report.Report{}, err
	}
	if len(wanted) > 0 {
		out.Checks = slices.DeleteFunc(out.Checks, func(c report.Check) bool { return !wanted[c.ID] })
		if len(out.Checks) != len(wanted) {
			return report.Report{}, rejectedReport("report_check_missing", errRecheckScope)
		}
	}
	return out, nil
}

// Decode only inputs to old-policy comparison and deviation matching. In
// particular, historical topology, port decisions and source excerpts can be large.
type archivedReviewDevice struct {
	Device    device.Device                       `json:"device"`
	Vendor    string                              `json:"vendor"`
	Source    report.Source                       `json:"source"`
	Layers    []string                            `json:"layers"`
	Policy    map[assess.RuleID]assess.RulePolicy `json:"policy"`
	EnabledBy map[assess.RuleID]string            `json:"enabled_by"`
	Results   []archivedReviewResult              `json:"results"`
}

// Historical matching uses structured identity and effective expectations.
type archivedReviewResult struct {
	Finding struct {
		Rule     assess.RuleID    `json:"rule"`
		Subject  assess.Subject   `json:"subject"`
		Fields   []evidence.Field `json:"fields"`
		Expected string           `json:"expected"`
		Actual   string           `json:"actual"`
	} `json:"finding"`
	Waiver *struct{} `json:"waiver"`
}

func (row archivedReviewDevice) review(wanted map[assess.RuleID]bool) report.Device {
	var results []report.Result
	for _, r := range row.Results {
		f := r.Finding
		if r.Waiver == nil && (len(wanted) == 0 || wanted[f.Rule]) {
			results = append(results, report.Result{Finding: assess.Finding{Rule: f.Rule, Subject: f.Subject, Fields: f.Fields, Expected: f.Expected, Actual: f.Actual}})
		}
	}
	if len(wanted) > 0 {
		maps.DeleteFunc(row.Policy, func(id assess.RuleID, _ assess.RulePolicy) bool { return !wanted[id] })
		maps.DeleteFunc(row.EnabledBy, func(id assess.RuleID, _ string) bool { return !wanted[id] })
	}
	return report.Device{Device: row.Device, Vendor: row.Vendor, Source: row.Source, Layers: row.Layers, Policy: row.Policy, EnabledBy: row.EnabledBy, Results: results}
}
