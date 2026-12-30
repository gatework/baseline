package cli

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

// ReportHeader projects a validated manifest, never a local artifact name.
// Generated orders reports, not the individual observations used for closure.
type ReportHeader struct {
	Ref       evidence.Digest `json:"report_ref"`
	Generated time.Time       `json:"generated_at"`
	Scope     evidence.Digest `json:"scope_sha256"`
	Integrity string          `json:"integrity"`
	Summary   catalogSummary  `json:"summary"`
}

// ListReports shares discovery with issues reports. Remote readers may
// select only reports that still bind to the complete current inventory.
func ListReports(ctx context.Context, dir string, h bootstrap.History, at time.Time) ([]ReportHeader, int, error) {
	if h.Environment == "" || h.Members == nil {
		return nil, 0, rejectedReport("invalid_report", errReport)
	}
	catalog := reportCatalog{Environment: h.Environment}
	if err := catalog.scanDirectory(ctx, dir, h.Members, at); err != nil {
		return nil, 0, err
	}
	// A copy of a report, including a re-sharded copy, isn't a second report.
	slices.SortFunc(catalog.Rows, func(a, b catalogEntry) int {
		return cmp.Or(b.Generated.Compare(a.Generated), cmp.Compare(a.Manifest, b.Manifest))
	})
	seen := map[evidence.Digest]bool{}
	rows := make([]ReportHeader, 0, len(catalog.Rows))
	invalid := catalog.Invalid
	for _, item := range catalog.Rows {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		if item.Summary == nil || seen[item.Digest] {
			continue
		}
		if item.Summary.Unverified != 0 || VerifyReportRef(ctx, dir, item.Name, string(item.Manifest)) != nil {
			invalid++
			continue
		}
		seen[item.Digest] = true
		rows = append(rows, ReportHeader{Ref: item.Manifest, Generated: item.Generated, Scope: item.Scope, Integrity: item.Integrity, Summary: *item.Summary})
	}
	return rows, invalid, ctx.Err()
}

// ComparisonRequest is an offline, reference-only subset of issues handoff.
// Selection is fixed before comparison. State and severity only filter rows.
type ComparisonRequest struct {
	Before, After, Device, Rule, State, Severity string
	Offset, Limit                                int
}

// ComparisonRow exposes only the public projection of a report transition.
// There is deliberately no field for a successful verification.
type ComparisonRow struct {
	issues.Change
	Kind    string `json:"kind"`
	Service string `json:"service_recovery,omitempty"`
	Next    string `json:"next_step"` // A recommendation. MCP reserves next_action for callable objects.
}

// Comparison contains a whole-scope summary and one page of transitions.
type Comparison struct {
	Before   string          `json:"before_ref"`
	After    string          `json:"after_ref"`
	Scope    shiftScope      `json:"scope"`
	Counts   shiftCounts     `json:"summary"`
	Revision string          `json:"revision"`
	Offset   int             `json:"offset"`
	Next     int             `json:"next_offset,omitempty"`
	Total    int             `json:"total"`
	Rows     []ComparisonRow `json:"rows"`
	Status   string          `json:"-"`
}

func observedReport(ctx context.Context, dir string, h bootstrap.History, ref, key string) (*shiftSource, error) {
	name, expected, err := ResolveReportRef(ctx, dir, ref)
	if err != nil {
		return nil, err
	}
	s := &shiftSource{dir: dir, name: name, history: h}
	if err := s.selectMembers(ctx, func(d device.Device) bool { return key == "" || key == shiftDeviceKey(d) }); err != nil {
		return nil, err
	}
	if s.unbound || s.meta.Digest != expected || s.meta.Report.GeneratedAt.IsZero() {
		return nil, rejectedReport("invalid_report", errReport)
	}
	if err := VerifyReportRef(ctx, dir, name, ref); err != nil {
		return nil, err
	}
	if err := h.RestoreHandoffTimes(ctx, s.sources); err != nil {
		return nil, err
	}
	return s, nil
}

func (q ComparisonRequest) options() (handoffOptions, error) {
	var o handoffOptions
	o.state = cmp.Or(q.State, "all")
	o.limit, o.offset = q.Limit, q.Offset
	if q.Before == q.After || !slices.Contains(shiftStates, o.state) || o.state == "config_resolved" || o.limit < 1 || o.limit > 100 || o.offset < 0 {
		return o, rejectedReport("invalid_report", errReport)
	}
	if q.Severity != "" {
		if o.state == "gaps" || o.state == "scope" {
			return o, rejectedReport("invalid_report", errReport)
		}
		threshold, err := assess.ParseSeverity(q.Severity)
		if err != nil {
			return o, err
		}
		o.threshold = threshold
	}
	if q.Rule != "" {
		o.checks = []string{q.Rule}
	}
	return o, nil
}

// CompareReports joins fixed reports by device, rule, object and deviation.
// Keep both read passes bound to the same bytes. A later pass, even over
// verified observations, is not a recheck of an individual finding.
func CompareReports(ctx context.Context, dir string, h bootstrap.History, at time.Time, q ComparisonRequest) (Comparison, error) {
	var out Comparison
	o, err := q.options()
	if err != nil {
		return out, err
	}
	a, err := observedReport(ctx, dir, h, q.Before, q.Device)
	if err != nil {
		return out, err
	}
	b, err := observedReport(ctx, dir, h, q.After, q.Device)
	if err != nil {
		return out, err
	}
	names, err := chooseShiftChecks(a, b, o.issueOptions)
	if err != nil {
		return out, err
	}
	result := newShift(a, b, names)
	if err := comparePage(ctx, at, a, b, result, q, o); err != nil {
		return out, err
	}
	if err := VerifyReportRef(ctx, dir, a.name, q.Before); err != nil {
		return out, err
	}
	if err := VerifyReportRef(ctx, dir, b.name, q.After); err != nil {
		return out, err
	}
	out = Comparison{Before: q.Before, After: q.After, Scope: result.Scope, Counts: result.Counts,
		Revision: result.Revision, Offset: result.Offset, Next: result.Next, Total: result.Total,
		Rows: make([]ComparisonRow, 0, len(result.Rows)), Status: result.status()}
	for _, r := range result.Rows {
		out.Rows = append(out.Rows, ComparisonRow{Change: r.Change, Kind: r.Kind, Service: r.Service, Next: r.Next})
	}
	return out, ctx.Err()
}
