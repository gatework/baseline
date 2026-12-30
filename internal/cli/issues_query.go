package cli

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/iface"
)

var interfaceName = regexp.MustCompile(`(?i)^(?:gigabitethernet|tengigabitethernet|ten-gigabitethernet|xgigabitethernet|ethernet|ge|xge|xe-|ge-|gi|eth|te|hundredgige|fortygige|bridge-aggregation|port-channel|eth-trunk|po|vlan|vlan-interface)[0-9]+(?:[/.:][0-9]+)*$`)

type issueRow struct {
	issues.Risk
	Name  string `json:"device_name"`
	Label string `json:"object_name"`
}

type issueGap struct {
	issues.Gap
	Name       string           `json:"device_name"`
	Kind       string           `json:"kind"`
	Basis      report.TimeBasis `json:"time_basis,omitempty"`
	RecordedAt time.Time        `json:"recorded_at,omitzero"`
	Snapshot   evidence.Digest  `json:"snapshot_id,omitempty"`
	selector   string
}

type issueCounts struct {
	issues.Coverage
	Partial          bool `json:"partial"`
	Checks           int  `json:"checks"`
	archived         bool
	ReferenceReasons map[string]int `json:"reference_reasons,omitempty"`
	Devices          int            `json:"devices"`
	Open             int            `json:"open"`
	Waived           int            `json:"waived"`
	Gaps             int            `json:"gaps"`
	Reasons          map[string]int `json:"gap_reasons,omitempty"`
}

type issueResult struct {
	GroupBy          string         `json:"group_by,omitempty"`
	Groups           []issues.Group `json:"groups,omitempty"`
	ReportSummary    *issueCounts   `json:"report_summary,omitempty"`
	SourcePartial    bool           `json:"source_partial"`
	ScopePartial     bool           `json:"scope_partial"`
	Matched          int            `json:"matched"`
	PageCount        int            `json:"page_count"`
	IncludeReference bool           `json:"include_reference,omitempty"`
	Formal           bool           `json:"formal_report"`

	LimitReason  string             `json:"closure_limit,omitempty"`
	Basis        string             `json:"time_basis,omitempty"`
	Environment  string             `json:"environment,omitempty"`
	Source       string             `json:"source"`
	Name         string             `json:"report_name,omitempty"`
	Digest       evidence.Digest    `json:"report_sha256,omitempty"`
	Revision     string             `json:"revision"`
	Summary      issueCounts        `json:"summary"`
	Offset       int                `json:"offset"`
	Total        int                `json:"total"`
	Next         int                `json:"next_offset,omitempty"`
	Rows         []issueRow         `json:"rows"`
	Gaps         []issueGap         `json:"gaps,omitempty"`
	Detail       *issues.Diagnosis  `json:"diagnosis,omitempty"`
	Advice       *issues.Guidance   `json:"guidance,omitempty"`
	Verification *issueVerification `json:"verification,omitempty"`
	Partial      bool               `json:"partial"`
}

func verificationStatus(state string) string {
	switch state {
	case "config_resolved":
		return "ok"
	case "still_open":
		return "findings"
	default:
		return "partial"
	}
}

func (r *issueResult) ResultStatus() string {
	if r.Verification != nil {
		return verificationStatus(r.Verification.State)
	}
	if r.Partial || r.Summary.Gaps > 0 {
		return "partial"
	}
	if r.Summary.Open > 0 {
		return "findings"
	}
	return "ok"
}

type issueQuery struct {
	breakdown *issues.Breakdown
	action    string
	opt       issueOptions
	at        time.Time
	nav       []string
	result    issueResult
	spans     []issues.RiskSpan
	selected  *report.Device
	checks    []report.Check
}

func newIssueQuery(action string, opt issueOptions, at time.Time, nav []string) *issueQuery {
	return &issueQuery{action: action, opt: opt, at: at, nav: nav, result: issueResult{
		Rows: []issueRow{}, Offset: opt.offset, Source: "current", Name: opt.from,
	}}
}

func (q *issueQuery) run(ctx context.Context, scan issueScan) (*issueResult, error) {
	r := &q.result
	h := sha256.New()
	enc := json.NewEncoder(h)
	// Hash observed inputs, never report generation time or the current page.
	if err := enc.Encode([]any{"baseline.issues/v1", q.action, q.nav, q.opt.state, q.opt.severity, q.opt.includeReference, q.opt.groupBy}); err != nil {
		return nil, err
	}
	if q.opt.saved() && q.opt.id == "" {
		r.ReportSummary = &issueCounts{archived: true}
		r.Summary.archived = true
	}
	if q.action == "summary" {
		q.breakdown = issues.NewBreakdown(q.opt.groupBy, false)
		r.GroupBy = q.opt.groupBy
	}
	archive, err := scan(ctx, func(env string, d report.Device, scope issueScope) error {
		if !q.opt.saved() {
			if err := enc.Encode(&d); err != nil {
				return err
			}
		}
		return q.consume(ctx, env, d, scope)
	})
	if err != nil {
		return nil, err
	}
	if q.opt.saved() {
		r.Source = "report"
		r.Formal = archive.Report.PolicyBasis == policyFormal && archive.Report.Environment != "" && archive.Report.SchemaVersion == report.SchemaVersion
	}
	if r.Summary.Devices == 0 && q.opt.id == "" {
		return nil, workflow.ErrNoTargets
	}
	q.pageGroups()
	r.setScope(archive.Partial, q.opt.includeReference)
	r.Environment = archive.Report.Environment
	r.Digest = archive.Digest
	if r.Detail != nil && archive.Report.StandardDigest.Valid() {
		r.Detail.Standard = archive.Report.StandardDigest
	}
	if err := enc.Encode([]any{r.Environment, r.Digest, archive.Report.Checks, r.Summary, r.Total, r.Partial}); err != nil {
		return nil, err
	}
	r.Revision = hex.EncodeToString(h.Sum(nil))
	if q.opt.revision != "" && q.opt.revision != r.Revision {
		return nil, usageError("证据或筛选条件已变化，请从第一页重新查询")
	}
	if q.opt.id != "" {
		switch r.Total {
		case 0:
			return nil, usageError("当前范围中找不到该问题，请核对报告与完整 ID")
		case 1:
			guide := issues.Explain(r.Rows[0].Rule, r.Rows[0].Code)
			r.Advice = &guide
		default:
			return nil, usageError("问题 ID 前缀不唯一，请提供更长的 ID")
		}
		return r, nil
	}
	if q.opt.offset > r.Total {
		return nil, usageError("--offset 超过当前范围的记录数")
	}
	if q.action == "list" && q.opt.offset > 0 && q.opt.offset < r.Total {
		if err := q.fillPage(ctx, scan); err != nil {
			return nil, err
		}
	}
	r.PageCount = len(r.Rows) + len(r.Gaps) + len(r.Groups)
	if r.PageCount+q.opt.offset < r.Total {
		r.Next = r.PageCount + q.opt.offset
	}
	return r, nil
}

func (r *issueResult) setScope(partial, includeReference bool) {
	// Preserve the v1 exit status. A partial archive can still have a fully
	// assessed selection, and local gaps can exist in a report marked OK.
	r.SourcePartial = partial
	r.ScopePartial = r.Summary.Gaps > 0
	r.Summary.Partial = r.ScopePartial
	r.Partial = partial || r.ScopePartial
	if report := r.ReportSummary; report != nil {
		report.Partial = partial || report.Gaps > 0
	}
	r.Matched = r.Total
	r.PageCount = len(r.Rows) + len(r.Gaps) + len(r.Groups)
	r.IncludeReference = includeReference
}

func (q *issueQuery) consume(ctx context.Context, env string, d report.Device, scope issueScope) error {
	r := &q.result
	checks := scope.selected
	if r.ReportSummary != nil && len(scope.all) != len(checks) {
		v, err := (issues.Query{IncludeStates: true}).Project(ctx, env, &d, scope.all, q.at)
		if err != nil {
			return err
		}
		r.ReportSummary.count(&d, v, q.at)
	}
	if checks == nil {
		return nil
	}
	if q.opt.id != "" {
		return q.locate(ctx, env, d, checks)
	}
	var rows []issueRow
	query := issues.Query{IncludeStates: true}
	var groupRows []issues.Risk
	if q.breakdown != nil {
		query.List = func(risk issues.Risk, _ report.Deviation) { groupRows = append(groupRows, risk) }
	}
	if q.action == "list" {
		query.List = func(risk issues.Risk, part report.Deviation) {
			if q.matches(risk) {
				rows = append(rows, localIssue(&d, risk, part))
			}
		}
	}
	v, err := query.Project(ctx, env, &d, checks, q.at)
	if err != nil {
		return err
	}
	reason := r.Summary.count(&d, v, q.at)
	if r.ReportSummary != nil && len(scope.all) == len(checks) {
		r.ReportSummary.count(&d, v, q.at)
	}
	if q.breakdown != nil {
		q.breakdown.Add(env, &d, v, groupRows)
		return nil
	}
	if q.action == "gaps" {
		q.appendGaps(&d, checks, v.Gaps, reason)
		return nil
	}
	r.Total += len(rows)
	if len(rows) == 0 {
		return nil
	}
	if q.opt.offset == 0 {
		r.Rows = append(r.Rows, rows...)
		slices.SortFunc(r.Rows, compareIssue)
		if len(r.Rows) > q.opt.limit {
			clear(r.Rows[q.opt.limit:])
			r.Rows = r.Rows[:q.opt.limit]
		}
		return nil
	}
	slices.SortFunc(rows, compareIssue)
	risks := make([]issues.Risk, len(rows))
	for i := range rows {
		risks[i] = rows[i].Risk
	}
	q.spans = issues.RiskSpans(q.spans, risks)
	return nil
}

func (q *issueQuery) locate(ctx context.Context, env string, d report.Device, checks []report.Check) error {
	r := &q.result
	query := issues.Query{Visit: func(risk issues.Risk, part report.Deviation, detail func() issues.Diagnosis) {
		if !strings.HasPrefix(risk.Finding, q.opt.id) {
			return
		}
		r.Total++
		if r.Total != 1 {
			return
		}
		diagnosis := detail()
		r.Detail = &diagnosis
		r.Rows = append(r.Rows, localIssue(&d, risk, part))
		q.selected, q.checks = &d, checks
		r.Basis = string(report.ParseTimeBasis(string(d.Source.TimeBasis)))
		r.LimitReason = r.Summary.Count(&d, issues.Projection{}, q.at, q.opt.saved())
		r.Summary.Devices, r.Summary.Checks = 1, 1
		if risk.Open {
			r.Summary.Open, r.Summary.Assessed = 1, 1
		} else {
			r.Summary.Waived, r.Summary.WaivedChecks = 1, 1
		}
		if !diagnosis.EvidenceComplete {
			r.Summary.Gaps, r.Summary.GapDevices = 1, 1
		}
	}}
	_, err := query.Project(ctx, env, &d, checks, q.at)
	return err
}

func (q *issueQuery) matches(row issues.Risk) bool {
	return row.Rank >= q.opt.threshold && (q.opt.state == "all" || row.Open == (q.opt.state == "open"))
}

func (q *issueQuery) fillPage(ctx context.Context, scan issueScan) error {
	selected := issues.SelectSpans(q.spans, q.opt.offset, q.opt.limit)
	changed := usageError("报告内容已变化，请从第一页重新查询")
	r := &q.result
	replay, err := scan(ctx, func(env string, d report.Device, scope issueScope) error {
		checks := scope.selected
		if checks == nil {
			return nil
		}
		key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
		spans := selected[key]
		if len(spans) == 0 {
			return nil
		}
		var rows []issueRow
		_, err := (issues.Query{List: func(row issues.Risk, part report.Deviation) {
			if q.matches(row) {
				rows = append(rows, localIssue(&d, row, part))
			}
		}}).Project(ctx, env, &d, checks, q.at)
		if err != nil {
			return err
		}
		slices.SortFunc(rows, compareIssue)
		for _, span := range spans {
			if span.End > len(rows) {
				return changed
			}
			r.Rows = append(r.Rows, rows[span.Begin:span.End]...)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if replay.Digest != r.Digest || len(r.Rows) != min(q.opt.limit, r.Total-q.opt.offset) {
		return changed
	}
	slices.SortFunc(r.Rows, compareIssue)
	return nil
}

func compareIssue(x, y issueRow) int { return issues.CompareRisk(x.Risk, y.Risk) }
func issueDeviceName(d *report.Device) string {
	return sanitize(cmp.Or(d.Device.Name, d.Device.ID, d.Device.Mgmt.String()))
}

// Only known physical interface names are suitable as local object labels.
// Other object paths may contain credentials, endpoints or untrusted text.
func localIssue(d *report.Device, risk issues.Risk, part report.Deviation) issueRow {
	label := shortIssue(risk.Object)
	switch risk.Rule {
	case "clock.timezone":
		label = "设备时区"
	case "ntp.enabled", "ntp.auth", "ntp.source":
		label = "NTP 服务"
	case "service.ssh", "service.ssh_acl", "service.sshv1":
		label = "SSH 服务"
	case "service.telnet":
		label = "Telnet 服务"
	case "logging.enabled", "logging.source":
		label = "日志服务"
	case "snmp.default_community", "snmp.community_acl", "snmp.write_community":
		label = "SNMP 团体字（已隐藏）"
	}
	if part.ObjectKey == "device" && label == shortIssue(risk.Object) {
		label = "设备"
	}
	port := part.Port
	if port == "" && strings.HasPrefix(part.ObjectKey, "interface:") {
		var sub assess.Subject
		if sub.UnmarshalText([]byte(part.ObjectKey)) == nil {
			port = sub.Key()
		}
	}
	if len(port) > 0 && len(port) <= 64 && iface.Safe(port) && interfaceName.MatchString(port) {
		label = port
	}
	return issueRow{risk, issueDeviceName(d), label}
}

func shortIssue(id string) string { return id[:min(len(id), issuePrefixLen)] }

func (q *issueQuery) pageGroups() {
	r := &q.result
	if q.breakdown != nil {
		groups := q.breakdown.Rows()
		r.Total = len(groups)
		first := min(q.opt.offset, r.Total)
		r.Groups = groups[first : first+min(q.opt.limit, r.Total-first)]
	}
}
