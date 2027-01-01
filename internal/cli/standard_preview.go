package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
)

func verifyStandardMembers(inventory, selected []device.Device, exact bool) error {
	stale := usageError("快照成员与当前清单不一致，请核对站点范围、设备身份和快照")
	if exact && len(inventory) != len(selected) {
		return stale
	}
	known := make(map[string]device.Device, len(inventory))
	for _, d := range inventory {
		known[d.ID] = d
	}
	for _, d := range selected {
		current, ok := known[d.ID]
		if !ok || current.Mgmt != d.Mgmt || current.Name != d.Name || current.Platform != d.Platform || current.Vendor != d.Vendor ||
			current.Model != d.Model || current.Site != d.Site || current.Role != d.Role || !maps.Equal(current.Labels, d.Labels) {
			return stale
		}
		delete(known, d.ID)
	}
	return nil
}

type standardTrial struct {
	edit        standardEdit
	evaluatedOn string
	before      *previousRequirements
	preview     StandardPreview
	change      string
	document    standardDocument
	updated     []byte
}

func (a *app) previewStandard(cmd *cobra.Command, o standardOptions, prior *standardRecord) error {
	save := cmd.Name() == "save"
	if save && (!validReportName(o.name) || !evidence.Digest(o.confirm).Valid()) {
		return usageError(textStandardDraftHelp)
	}
	if prior == nil && (!policy.ExactScope(o.Scope) || len(a.read.Select) != 1 || len(a.read.Exclude) > 0 || o.Check == "") {
		return usageError("请指定一个 --check 和一个精确的 --select site=站点 或 --select id=设备，不能使用 --exclude")
	}
	if cmd.Flags().Changed("review-plan") && len(o.ReviewPlans) == 0 {
		return usageError(textPlanDigestRequired)
	}
	if o.Recommendation == "" && (cmd.Flags().Changed("quorum") || cmd.Flags().Changed("min-samples") || cmd.Flags().Changed("exact-endpoints")) {
		return usageError("样本条件仅用于复核 --recommendation")
	}
	ctx := cmd.Context()
	trial, err := a.standardTrial(ctx, o.standardEdit, standardPreviewVersion, prior)
	if err != nil {
		return err
	}
	p := trial.preview
	if err := o.pageImpact(&p.Impact); err != nil {
		return err
	}
	if save {
		if o.confirm != string(p.PreviewDigest) {
			return usageError("试算摘要不符，范围、证据或标准可能已变化，请重新 preview")
		}
		if p.Impact.Partial {
			return usageError("所选范围证据不足，无法保存候选，请核对快照后重新试算")
		}
		p.Name = o.name
		if err := a.saveStandard(ctx, p, trial); err != nil {
			return err
		}
	}
	if err := a.writeStandardPreview(cmd, p, &trial, prior); err != nil {
		return err
	}
	if p.Impact.Partial {
		return errIncomplete
	}
	return nil
}

func writeStandardChange(w io.Writer, p *StandardPreview, expires string) {
	p.Before.write(w)
	if p.Change != "" {
		fmt.Fprintf(w, textStandardTrialTarget, standardTarget(p.Before.target(), expires))
	}
	if !p.PlansReviewed {
		fmt.Fprintln(w, textStandardPlansUnchecked)
	}
}

func (a *app) writeStandardPreview(cmd *cobra.Command, p StandardPreview, trial *standardTrial, prior *standardRecord) error {
	save := p.Name != ""
	if a.json {
		if prior != nil {
			return writeResult(cmd, prior.recalculation(p, trial.evaluatedOn))
		}
		return writeResult(cmd, p)
	}
	w := cmd.OutOrStdout()
	if prior != nil {
		prior.recalculation(p, trial.evaluatedOn).write(w)
	}
	fmt.Fprintf(w, textStandardTrialHeader, p.Environment, term.SingleLine(p.Scope), p.Check)
	writeStandardChange(w, &p, trial.edit.Expires)
	if err := p.Impact.write(cmd, "table"); err != nil {
		return err
	}
	switch {
	case !a.localStandards():
		return nil
	case save:
		if p.Impact.NextOffset > 0 || p.Impact.NextLayerOffset > 0 {
			fmt.Fprintln(w, textStandardReviewPages)
		}
		fmt.Fprintf(w, textStandardSavedReview, p.Name, standardStep(p.Environment, "show", "--name", p.Name))
	case p.Impact.Partial:
		fmt.Fprintln(w, textStandardTrialIncomplete)
	default:
		return a.writeDraftStep(cmd.Context(), w, trial)
	}
	return nil
}

func (a *app) standardTrial(ctx context.Context, e standardEdit, version int, prior *standardRecord) (standardTrial, error) {
	var out standardTrial
	if !policy.ExactScope(e.Scope) || e.Snapshot != a.snapshotID || !evidence.Digest(e.Snapshot).Valid() {
		return out, usageError("请核对固定快照及精确范围")
	}
	filter, err := policy.ParseSelector(e.Scope)
	if err != nil {
		return out, err
	}
	cfg, err := a.load(ctx)
	if err != nil {
		return out, err
	}
	if cfg.Pinned == nil || cfg.Snapshot != e.Snapshot || (e.Environment != "" && cfg.Environment != e.Environment) {
		return out, usageError("需要当前环境的固定快照")
	}
	e.Environment = cfg.Environment
	at := a.env.Now()
	clock := func() time.Time { return at }
	formal, err := bootstrap.BuildAt(ctx, cfg, cfg.Logger, clock)
	if err != nil {
		return out, err
	}
	rule, err := bootstrap.PublicRule(e.Check)
	if err != nil || rule == "custom" || rule == "" {
		return out, workflow.ErrUnknownCheck
	}
	selection, err := a.standardSelection(ctx, formal, filter, cfg.Environment)
	if err != nil {
		return out, err
	}
	out.document, err = a.standardSource(ctx, cfg, formal.Policy.Digest())
	if err != nil {
		return out, err
	}
	body, err := e.adjust(ctx, formal, filter, selection.Devices(), out.document.policy, at, prior)
	if err != nil {
		return out, err
	}
	out.updated, body, err = out.document.prepare(body)
	if err != nil {
		return out, err
	}
	trial, err := bootstrap.BuildAt(ctx, cfg.WithPolicy(bootstrap.Policy{Inline: body}), cfg.Logger, clock)
	if err != nil {
		return out, usageError("候选标准无效，请核对检查项和参数")
	}
	if err := trial.Runner.ValidateDevices(ctx, selection.Devices()); err != nil {
		if errors.Is(err, check.ErrServerMinimum) {
			return out, usageError("仅允许清单内服务器时，去重后的数量必须达到正式最低要求，请补全清单后重新试算")
		}
		return out, usageError("参数不适用，请用 standard show 核对类型和约束。切换 servers 与 endpoints 时须显式清空另一项")
	}
	out.evaluatedOn = at.Format(time.DateOnly)
	out.edit = e
	// A persisted suggestion is always re-resolved from its reference. Only
	// the private review summary retains the resolved target for comparison.
	if out.edit.Recommendation != "" {
		out.edit.Params = ""
	}
	out.preview, err = a.compareStandard(ctx, e, impactQuery{formal: formal, trial: trial, at: at}, selection, version, out.document)
	if err == nil {
		err = out.describe(ctx, e, formal, selection.Devices(), at, a.localStandards())
	}
	return out, err
}

func (a *app) standardSelection(ctx context.Context, app *bootstrap.App, filter device.Selector, env string) (workflow.Selection, error) {
	name, ds, err := a.standardInventory(ctx, filter)
	if err != nil {
		return workflow.Selection{}, err
	}
	if name != env {
		return workflow.Selection{}, usageError("快照与标准所属环境不一致")
	}
	selection, err := app.Runner.Select(ctx, filter)
	if err != nil {
		return workflow.Selection{}, err
	}
	return selection, verifyStandardMembers(ds, selection.Devices(), true)
}

func (e *standardEdit) adjust(ctx context.Context, app *bootstrap.App, filter device.Selector, targets []device.Device, body []byte, at time.Time, prior *standardRecord) ([]byte, error) {
	if e.Waiver != "" {
		// An existing ID may now refer to a different subject.
		if prior != nil && prior.Formal != app.Policy.Digest() {
			return nil, ncli.WithIssue(usageError(textWaiverReviewAgain), "waiver", "standard_changed")
		}
		if e.Params != "" || e.Recommendation != "" {
			return nil, usageError("豁免续期不能同时修改检查参数")
		}
		return policy.RenewWaiver(body, e.Waiver, e.Owner, e.Reason, e.Expires, e.Scope, e.Check, at)
	}
	if e.Owner != "" || e.Reason != "" || e.Expires != "" || (e.Recommendation == "") == (e.Params == "") {
		return nil, usageError("请选择 --params 或 --recommendation 其中一项，续期字段须配合 --waiver")
	}
	raw := e.Params
	if e.Recommendation != "" {
		_, refs, err := e.recommendations(ctx, app, filter, targets, at)
		if err != nil {
			return nil, err
		}
		if prior != nil {
			e.Recommendation = e.renewRecommendation(refs, prior.Formal)
		}
		raw = refs[evidence.Digest(e.Recommendation)]
		e.Params = raw
		if raw == "" {
			return nil, ncli.WithIssue(usageError(textConsensusReviewAgain), "recommendation", "recommendation_changed")
		}
	}
	params, err := policy.LiteralParameters(raw)
	if err != nil {
		return nil, usageError("--params 需要非空 JSON 对象，使用互不重复的参数名和固定值")
	}
	for name := range params {
		if check.SensitiveParam(e.Check, name) {
			return nil, usageError("敏感参数请通过受控配置流程维护")
		}
	}
	return policy.WithScopedParameters(body, e.Scope, e.Check, raw)
}

func (a *app) compareStandard(ctx context.Context, e standardEdit, q impactQuery, selection workflow.Selection, version int, source standardDocument) (StandardPreview, error) {
	var out StandardPreview
	ids := []assess.RuleID{assess.RuleID(e.Check)}
	// Wired access rules can change each other's applicability.
	if workflow.NeedsPeers(ids) {
		ids = []assess.RuleID{"nac.ports", "nac.dot1x", "iface.edge", "iface.vlan1"}
	}
	q.environment, q.snapshot, q.ids, q.focus = e.Environment, e.Snapshot, ids, assess.RuleID(e.Check)
	if len(e.ReviewPlans) > 0 {
		plans, err := a.impactPlans(ctx, e.Environment, e.ReviewPlans)
		if err != nil {
			return out, err
		}
		q.plans = plans
	}
	impact, err := q.run(ctx, selection)
	if err != nil {
		return out, err
	}
	confirm, err := e.previewDigest(version, source.identity(), impact.Revision)
	if err != nil {
		return out, err
	}
	return StandardPreview{Environment: e.Environment, Snapshot: e.Snapshot, Check: e.Check, Devices: impact.Devices,
		StandardDigest: q.formal.Policy.Digest(), CandidateDigest: q.trial.Policy.Digest(), PreviewDigest: confirm,
		Impact: impact, PlansReviewed: len(impact.Plans) > 0}, nil
}

// reviewStandard lets the local approver inspect an AI-prepared proposal
// without accepting another selector, template or set of parameters.
func (a *app) reviewStandard(cmd *cobra.Command, o standardOptions) error {
	if !a.localStandards() || a.snapshotID != "" || len(a.read.Select)+len(a.read.Exclude) != 0 || o.Check != "" {
		return usageError("审阅已保存候选时只需 --name，不能重新指定快照或范围")
	}
	ctx := cmd.Context()
	record, history, err := a.namedStandard(ctx, o.name)
	if err != nil {
		return err
	}
	if o.saved || history.State != "draft" {
		return a.showStandardHistory(cmd, o, history)
	}
	trial, err := a.reviewedTrial(ctx, record)
	if err != nil {
		return err
	}
	p := trial.preview
	p.Name = o.name
	if record.Saved != nil {
		p.SavedAt, p.SavedBy = record.Saved.At, record.Saved.By
	}
	if err := o.pageImpact(&p.Impact); err != nil {
		return err
	}
	if a.json {
		return writeResult(cmd, p)
	}
	fmt.Fprintf(cmd.OutOrStdout(), textStandardReviewHeader, p.Name, p.Environment, term.SingleLine(p.Scope), p.Check)
	writeStandardChange(cmd.OutOrStdout(), &p, record.Edit.Expires)
	if err := p.Impact.write(cmd, "table"); err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), textStandardAudit, p.CandidateDigest)
	return runError(err)
}
