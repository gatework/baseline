package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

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

func decodeRecheckReport(ctx context.Context, input io.Reader, sel device.Selector, ids []assess.RuleID, scope *reportBinding) (report.Report, error) {
	dec := json.NewDecoder(input)
	wanted := make(map[assess.RuleID]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	var schema string
	var out report.Report
	err := readMembers(ctx, dec, func(name string) error {
		switch name {
		case "schema":
			return dec.Decode(&schema)
		case "result":
			return readReviewResult(ctx, dec, &out, sel, wanted, scope)
		default:
			return dec.Decode(new(skippedJSON))
		}
	})
	if err != nil {
		return report.Report{}, fmt.Errorf("%s: %w", errReport, err)
	}
	if !supportedReport(schema, out.SchemaVersion) || dec.Decode(new(skippedJSON)) != io.EOF {
		return report.Report{}, rejectedReport("invalid_report_schema", errReport)
	}
	if err := scope.validate(&out); err != nil {
		return report.Report{}, err
	}
	for _, c := range out.Checks {
		delete(wanted, c.ID)
	}
	if len(wanted) > 0 {
		return report.Report{}, rejectedReport("report_check_missing", errRecheckScope)
	}
	if len(out.Checks) == 0 {
		return report.Report{}, rejectedReport("invalid_report_schema", errReport)
	}
	return out, nil
}

func readReviewResult(ctx context.Context, dec *json.Decoder, out *report.Report, sel device.Selector, wanted map[assess.RuleID]bool, scope *reportBinding) error {
	return readMembers(ctx, dec, func(name string) error {
		switch name {
		case "environment":
			return dec.Decode(&out.Environment)
		case "policy_basis":
			return dec.Decode(&out.PolicyBasis)
		case "policy_sha256":
			return dec.Decode(&out.PolicyDigest)
		case "schema_version":
			return dec.Decode(&out.SchemaVersion)
		case "checks":
			if err := dec.Decode(&out.Checks); err != nil {
				return err
			}
			if len(wanted) > 0 {
				out.Checks = slices.DeleteFunc(out.Checks, func(c report.Check) bool { return !wanted[c.ID] })
			}
			return nil
		case "devices":
			return readReviewDevices(ctx, dec, out, sel, wanted, scope)
		default:
			return dec.Decode(new(skippedJSON))
		}
	})
}

func readReviewDevices(ctx context.Context, dec *json.Decoder, out *report.Report, sel device.Selector, wanted map[assess.RuleID]bool, scope *reportBinding) error {
	t, err := dec.Token()
	if err != nil || t == nil {
		return err
	}
	if t != json.Delim('[') {
		return rejectedReport("invalid_report_schema", errReport)
	}
	for dec.More() {
		if err := ctx.Err(); err != nil {
			return err
		}
		var row archivedReviewDevice
		if err := dec.Decode(&row); err != nil {
			return err
		}
		if err := scope.check(row.Device, row.Source.Environment); err != nil {
			return err
		}
		if sel.Match(row.Device) {
			out.Devices = append(out.Devices, row.review(wanted))
		}
	}
	return requireDelimiter(dec, ']')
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
	Waiver *skippedJSON `json:"waiver"`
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

type skippedJSON struct{}

func (*skippedJSON) UnmarshalJSON([]byte) error { return nil }

func readMembers(ctx context.Context, dec *json.Decoder, read func(string) error) error {
	if err := requireDelimiter(dec, '{'); err != nil {
		return err
	}
	seen := map[string]bool{}
	for dec.More() {
		if err := ctx.Err(); err != nil {
			return err
		}
		t, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := t.(string)
		if !ok || seen[key] {
			return rejectedReport("invalid_report_schema", errReport)
		}
		seen[key] = true
		if err := read(key); err != nil {
			return err
		}
	}
	return requireDelimiter(dec, '}')
}

func requireDelimiter(dec *json.Decoder, want json.Delim) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t != want {
		return rejectedReport("invalid_report_schema", errReport)
	}
	return nil
}
