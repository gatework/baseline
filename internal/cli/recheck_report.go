package cli

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"maps"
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
	f, err := reportInput(ctx, path)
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
	return openReportContext(context.Background(), path, b)
}
func openReportContext(ctx context.Context, path string, b *reportBinding) (report.Report, error) {
	f, err := reportInput(ctx, path)
	if err != nil {
		return report.Report{}, runError(err)
	}
	defer f.Close()
	return decodeReport(ctx, f, b)
}

func decodeReport(ctx context.Context, input io.Reader, b *reportBinding) (report.Report, error) {
	r, err := decodeInto(ctx, input, reportLimit(input), b, new(report.Report))
	if err != nil {
		return report.Report{}, err
	}
	refs := newReportReferences()
	for _, d := range r.Devices {
		if err := ctx.Err(); err != nil {
			return report.Report{}, err
		}
		if err := refs.device(d.Device.ID, d.Rules); err != nil {
			return report.Report{}, err
		}
		for _, result := range d.Results {
			refs.rules[result.Finding.Rule] = true
		}
	}
	if err := refs.verify(r.Checks); err != nil {
		return report.Report{}, err
	}
	return r, nil
}

func reportLimit(input io.Reader) int64 {
	if _, ok := input.(*bundleReader); ok {
		return bundleLimit
	}
	return maxReportBytes
}

// Ordinary files and bundle parts use the same cancellation boundary.
type reportReader struct {
	io.LimitedReader
	check func() error
}

func (r *reportReader) Read(p []byte) (int, error) {
	if err := r.check(); err != nil {
		return 0, err
	}
	return r.LimitedReader.Read(p)
}

func decodeInto(ctx context.Context, input io.Reader, limit int64, b *reportBinding, result *report.Report, opts ...jsonv2.Options) (report.Report, error) {
	var doc struct {
		Schema        string         `json:"schema"`
		Operation     string         `json:"operation"`
		ResultVersion int            `json:"result_version"`
		Status        string         `json:"status"`
		Result        *report.Report `json:"result"`
	}
	doc.Result = result
	limited := &reportReader{io.LimitedReader{R: input, N: limit + 1}, ctx.Err}
	if err := jsonv2.UnmarshalRead(limited, &doc, opts...); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return report.Report{}, err
		}
		if _, ok := term.IssueOf(err); ok {
			return report.Report{}, err
		}
		return report.Report{}, rejectedReport("invalid_report_schema", errReport)
	}
	if err := ctx.Err(); err != nil {
		return report.Report{}, err
	}
	if doc.Result == nil || limited.N == 0 || !supportedReport(doc.Schema, doc.Operation, doc.ResultVersion, doc.Result.SchemaVersion) || len(doc.Result.Checks) == 0 || (!b.historical && doc.Result.SchemaVersion != report.SchemaVersion) {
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
	return *doc.Result, nil
}

// All rows contribute to validation, even when the caller selects a rule,
// excludes a device or discards a waived deviation. Checks may follow devices.
type reportReferences struct {
	devices  map[string]bool
	rules    map[assess.RuleID]bool
	outcomes map[assess.RuleID]bool
}

func newReportReferences() reportReferences {
	return reportReferences{
		devices:  make(map[string]bool),
		rules:    make(map[assess.RuleID]bool),
		outcomes: make(map[assess.RuleID]bool),
	}
}

func (r reportReferences) device(id string, outcomes []assess.RuleOutcome) error {
	if id == "" || r.devices[id] {
		return rejectedReport("invalid_report_device", errReport)
	}
	r.devices[id] = true
	// A report may display a subset of the executed checks. Extra outcomes
	// are valid, but a rule can have only one execution state per device.
	clear(r.outcomes)
	for _, o := range outcomes {
		if o.Rule == "" || r.outcomes[o.Rule] {
			return rejectedReport("invalid_report_rules", errReport)
		}
		r.outcomes[o.Rule] = true
	}
	return nil
}

func (r reportReferences) verify(checks []report.Check) error {
	for _, c := range checks {
		delete(r.rules, c.ID)
	}
	if len(r.rules) != 0 {
		return rejectedReport("report_check_missing", errRecheckScope)
	}
	return nil
}

// The report and recheck projections share one strict array reader, but
// decode different device fields. This keeps historic recheck input compact.
func deviceRows(ctx context.Context, consume func(*jsontext.Decoder, *[]report.Device) error) *jsonv2.Unmarshalers {
	return jsonv2.UnmarshalFromFunc(func(dec *jsontext.Decoder, devices *[]report.Device) error {
		start, err := dec.ReadToken()
		if err != nil || start.Kind() != '[' {
			return rejectedReport("invalid_report_schema", errReport)
		}
		for dec.PeekKind() != ']' {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := consume(dec, devices); err != nil {
				return err
			}
		}
		_, err = dec.ReadToken()
		return err
	})
}

func decodeRecheckReport(ctx context.Context, input io.Reader, sel device.Selector, ids []assess.RuleID, scope *reportBinding) (report.Report, error) {
	if err := ctx.Err(); err != nil {
		return report.Report{}, err
	}
	wanted := make(map[assess.RuleID]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	refs := newReportReferences()
	rows := deviceRows(ctx, func(dec *jsontext.Decoder, devices *[]report.Device) error {
		var row archivedReviewDevice
		if err := jsonv2.UnmarshalDecode(dec, &row); err != nil {
			return err
		}
		if err := refs.device(row.Device.ID, row.Rules); err != nil {
			return err
		}
		for _, res := range row.Results {
			refs.rules[res.Finding.Rule] = true
		}
		selected := sel.Match(row.Device)
		if err := scope.checkRow(row.Device, row.Source.Environment, selected); err != nil {
			return err
		}
		if selected {
			*devices = append(*devices, row.review(wanted))
		}
		return nil
	})
	out, err := decodeInto(ctx, input, reportLimit(input), scope, new(report.Report), jsonv2.WithUnmarshalers(rows))
	if err != nil {
		return report.Report{}, err
	}
	if err := refs.verify(out.Checks); err != nil {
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
	Rules     []assess.RuleOutcome                `json:"rules"`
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
