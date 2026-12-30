package cli

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

func (o repairPlanOptions) validateFindings(cmd *cobra.Command) error {
	if (len(o.findings) == 0 && o.group == "") == (o.preview == "") || (o.from == "") == (o.report == "") {
		return usageError("逐项整改需要指定 --from 或 --report，并选择问题 ID")
	}
	if o.preview != "" && !validIssueID(o.preview) {
		return usageError("预览需要 12–64 位十六进制问题 ID，请从 issues list 复制")
	}
	if o.from != "" && !validReportName(o.from) {
		return invalidReportName("from")
	}
	if len(o.findings) > 0 && cmd.Name() == "change" && !evidence.Digest(o.scopeDigest).Valid() {
		return usageError("--scope-sha256 需要完整的整改预览摘要")
	}
	for flag := range strings.FieldsSeq("select exclude check topic live snapshot policy env-file resume") {
		if cmd.Flags().Changed(flag) {
			return usageError("逐项整改按原报告定位，不能同时使用 --%s", flag)
		}
	}
	seen := make(map[string]bool, len(o.findings))
	for _, id := range o.findings {
		if !evidence.Digest(id).Valid() || seen[id] {
			return usageError("需要完整且不重复的问题 ID")
		}
		seen[id] = true
	}
	return nil
}

type findingReview struct {
	RepairRequest
	rules   map[string][]assess.RuleID
	details map[string]issues.Diagnosis
	plans   []remediate.Plan
	reason  string
}

func (req RepairRequest) prepare(ctx context.Context, ids []string, preview bool) (findingReview, error) {
	v := findingReview{RepairRequest: req, rules: make(map[string][]assess.RuleID), details: make(map[string]issues.Diagnosis)}
	r := req.Archive.Report
	if !req.Archive.Digest.Valid() || r.SchemaVersion != report.SchemaVersion || r.PolicyBasis != policyFormal || r.PolicyDigest != "" || (r.StandardDigest != "" && !r.StandardDigest.Valid()) {
		return v, errRepairSelection
	}
	if r.Environment == "" || r.Environment != req.History.Environment || req.History.Members == nil {
		return v, errRepairSelection
	}
	// A complete device in a partial fleet can be replayed for inspection
	// only. Never downgrade an incomplete device, unknown scope or issuance.
	if req.Archive.Partial && (!preview || r.Source.Selected <= len(r.Devices) || r.Incomplete() != 0) {
		v.reason = "incomplete_report"
	}
	requested := make(map[string]bool, len(ids))
	for _, id := range ids {
		requested[id] = true
	}
	for i := range r.Devices {
		if err := v.locate(ctx, &r.Devices[i], requested); err != nil {
			return v, err
		}
	}
	if len(v.details) != len(ids) {
		return v, errRepairSelection
	}
	for id := range req.targets {
		if _, ok := v.rules[id]; !ok {
			return v, errRepairSelection
		}
	}
	if v.reason != "" {
		return v, nil
	}
	pol, err := v.Config.CompiledPolicy(ctx)
	if err != nil {
		return v, err
	}
	if r.StandardDigest != "" && r.StandardDigest != pol.Digest() {
		v.reason = "report_policy_mismatch"
		return v, nil
	}
	v.History, err = req.History.WithNaming(req.Config)
	if err != nil {
		return v, err
	}
	r.Devices = slices.Clone(r.Devices)
	if err = v.History.RestoreTimes(ctx, r.Devices); err != nil {
		return v, err
	}
	for _, d := range r.Devices {
		if !d.Source.VerifiedForClosureAt(req.At) || d.Source.Environment != r.Environment {
			v.reason = "observation_unverified"
		}
	}
	v.Archive.Report = r
	return v, nil
}

func (v *findingReview) locate(ctx context.Context, d *report.Device, requested map[string]bool) error {
	ids := map[assess.RuleID]bool{}
	duplicate := false
	q := issues.Query{Visit: func(row issues.Risk, _ report.Deviation, detail func() issues.Diagnosis) {
		if !requested[row.Finding] {
			return
		}
		if _, ok := v.details[row.Finding]; ok {
			duplicate = true
			return
		}
		diag := detail()
		v.details[row.Finding] = diag
		if !row.Open {
			v.reason = "waived"
		} else if !diag.EvidenceComplete {
			v.reason = "incomplete_evidence"
		}
		id := assess.RuleID(row.Rule)
		ids[id] = true
		if related := remediate.CommunityChecks(); slices.Contains(related, id) {
			for _, rule := range related {
				ids[rule] = true
			}
		}
	}}
	r := v.Archive.Report
	if _, err := q.Project(ctx, r.Environment, d, r.Checks, v.At); err != nil {
		return err
	}
	if duplicate || len(ids) == 0 {
		return errRepairSelection
	}
	for id := range ids {
		if !slices.ContainsFunc(r.Checks, func(c report.Check) bool { return c.ID == id }) {
			v.reason = "report_check_scope_mismatch"
		}
	}
	v.rules[d.Device.ID] = slices.Sorted(maps.Keys(ids))
	return nil
}

// replay binds every selected device to its original batch or set. A source
// fallback must never silently switch a planning request to the latest data.
func (v *findingReview) replay(ctx context.Context) error {
	var pinned *snapshot.Set
	return v.replayBound(ctx, &pinned)
}
func (v *findingReview) replayBound(ctx context.Context, pinned **snapshot.Set) error {
	if v.reason != "" {
		return errRepairSelection
	}
	c := v.Config
	c.Pinned = *pinned
	r := v.Archive.Report
	for _, d := range r.Devices {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !d.Source.Snapshot.Valid() {
			c.Pinned = nil
		} else if c.Pinned == nil || c.Pinned.ID != string(d.Source.Snapshot) {
			set, err := snapshot.OpenBoundSetAt(ctx, v.History.Snapshots, r.Environment, string(d.Source.Snapshot), v.History.Members)
			if err != nil {
				return err
			}
			c.Pinned = set
		}
		*pinned = c.Pinned
		if err := v.replayDevice(ctx, c, d); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (v *findingReview) replayDevice(ctx context.Context, c bootstrap.Config, d report.Device) error {
	id := d.Device.ID
	req := bootstrap.AssessmentRequest{Device: d.Device, Rules: v.rules[id], Batch: d.Source.BatchID, At: v.At}
	sel, err := device.ParseSelection([]string{"ip=" + d.Device.Mgmt.String()}, nil)
	if err != nil {
		return err
	}
	saved := v.Archive.Report
	saved.Devices = []report.Device{d}
	targets := remediate.Targets{id: v.targets[id]}
	return v.History.WithAssessment(ctx, c, req, func(ctx context.Context, engine *bootstrap.App) error {
		p, err := engine.Remediation(ctx, sel, req.Rules, &saved, targets)
		if err != nil {
			return err
		}
		if len(p.Devices) != 1 || p.Devices[0].Device.ID != id {
			return errRepairSelection
		}
		v.plans = append(v.plans, p)
		return nil
	})
}

func (a *app) planFindings(cmd *cobra.Command, o repairPlanOptions) error {
	ctx := cmd.Context()
	req, err := a.repairRequest(ctx, o)
	if err != nil {
		return err
	}
	v, err := req.prepare(ctx, o.findings, false)
	if err != nil {
		return runError(err)
	}
	if v.reason != "" {
		return rejectedReport(v.reason, "该问题尚不能签发整改计划，请复核原报告、豁免和证据")
	}
	if err = v.replay(ctx); err != nil {
		return runError(err)
	}
	p, err := remediate.BindReview(v.plans, v.Archive.Digest, o.findings)
	if err != nil {
		return runError(err)
	}
	if p.Digest != o.scopeDigest {
		return runError(errors.New("整改范围或证据已变化，请重新预览"))
	}
	environment := v.History.Environment
	if environment != a.stateEnvironment {
		return rejectedReport("report_environment_mismatch", "原报告与计划环境不一致")
	}
	cfg := req.Config
	cfg.Snapshot = p.Snapshot
	return a.issueRepairPlan(cmd, o, p, cfg, nil, environment)
}
