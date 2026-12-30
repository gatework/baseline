package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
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
	before   *previousRequirements
	preview  StandardPreview
	change   string
	document standardDocument
	updated  []byte
}

func (a *app) previewStandard(cmd *cobra.Command, o standardOptions) error {
	save := cmd.Name() == "save"
	if save && (!validReportName(o.name) || !evidence.Digest(o.confirm).Valid()) {
		return usageError("保存需要有效的 --name 及 --confirm 完整试算摘要")
	}
	if !policy.ExactScope(o.Scope) || len(a.read.Select) != 1 || len(a.read.Exclude) > 0 || o.Check == "" {
		return usageError("请指定一个 --check 和一个精确的 --select site=站点 或 --select id=设备，不能使用 --exclude")
	}
	if o.Recommendation == "" && (cmd.Flags().Changed("quorum") || cmd.Flags().Changed("min-samples") || cmd.Flags().Changed("exact-endpoints")) {
		return usageError("样本条件仅用于复核 --recommendation")
	}
	ctx := cmd.Context()
	trial, err := a.standardTrial(ctx, o.standardEdit)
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
		o.Environment = p.Environment
		if err := a.saveStandard(ctx, p, o.standardEdit, trial); err != nil {
			return err
		}
	}
	if err := a.writeStandardPreview(cmd, p, o.Scope, save); err != nil {
		return err
	}
	if p.Impact.Partial {
		return errIncomplete
	}
	return nil
}

func (a *app) writeStandardPreview(cmd *cobra.Command, p StandardPreview, scope string, save bool) error {
	if a.json {
		if err := writeResult(cmd, p); err != nil {
			return err
		}
	} else {
		w := cmd.OutOrStdout()
		fmt.Fprintf(w, "离线试算  环境 %s  范围 %s  检查项 %s\n", p.Environment, term.SingleLine(scope), p.Check)
		p.Before.write(w)
		if p.Change != "" {
			fmt.Fprintf(w, "目标 %s\n", term.SingleLine(p.Change))
		}
		if save && (p.Impact.NextOffset > 0 || p.Impact.NextLayerOffset > 0) {
			fmt.Fprintf(w, "后续页请使用 standard show --name %s 及下方续页参数。\n", p.Name)
		}
		if err := p.Impact.write(cmd, "table"); err != nil {
			return err
		}
		switch {
		case save:
			fmt.Fprintf(w, "已保存候选 %s，正式标准未变。先用 standard show --name 核对范围和目标，人工发布时提供候选摘要 %s 和审批工单。\n", p.Name, p.CandidateDigest)
		case p.Impact.Partial:
			fmt.Fprintln(w, "证据不足，请核对快照后重新试算。")
		default:
			fmt.Fprintf(w, "确认后，沿用范围及参数执行 standard save --name 名称 --confirm %s\n", p.PreviewDigest)
		}
	}
	return nil
}

func (a *app) standardTrial(ctx context.Context, e standardEdit) (standardTrial, error) {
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
	body, err := e.adjust(ctx, formal, filter, selection.Devices(), out.document.policy, at)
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
	out.preview, err = e.compare(ctx, formal, trial, selection, at, out.document)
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

func (e *standardEdit) adjust(ctx context.Context, app *bootstrap.App, filter device.Selector, targets []device.Device, body []byte, at time.Time) ([]byte, error) {
	if e.Waiver != "" {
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
		raw = refs[evidence.Digest(e.Recommendation)]
		e.Params = raw
		if raw == "" {
			return nil, usageError("建议已变化或未达标，请核对快照、范围、样本条件后重新 suggest")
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

func (e *standardEdit) compare(ctx context.Context, formal, trial *bootstrap.App, selection workflow.Selection, at time.Time, source standardDocument) (StandardPreview, error) {
	var out StandardPreview
	ids := []assess.RuleID{assess.RuleID(e.Check)}
	// Wired access rules can change each other's applicability.
	if workflow.NeedsPeers(ids) {
		ids = []assess.RuleID{"nac.ports", "nac.dot1x", "iface.edge", "iface.vlan1"}
	}
	q := impactQuery{formal: formal, trial: trial, environment: e.Environment, snapshot: e.Snapshot, ids: ids, at: at, focus: assess.RuleID(e.Check)}
	impact, err := q.run(ctx, selection)
	if err != nil {
		return out, err
	}
	intent, err := json.Marshal(e)
	if err != nil {
		return out, nboot.FieldError("params")
	}
	confirm := evidence.NewHasher("baseline/standard-preview/v1").String("intent", string(intent)).
		String("source", string(source.identity())).String("impact", string(impact.Revision)).Sum()
	return StandardPreview{Environment: e.Environment, Snapshot: e.Snapshot, Check: e.Check, Devices: impact.Devices, StandardDigest: formal.Policy.Digest(), CandidateDigest: trial.Policy.Digest(), PreviewDigest: confirm, Impact: impact}, nil
}

// reviewStandard lets the local approver inspect an AI-prepared proposal
// without accepting another selector, template or set of parameters.
func (a *app) reviewStandard(cmd *cobra.Command, o standardOptions) error {
	if !a.localStandards() || a.snapshotID != "" || len(a.read.Select)+len(a.read.Exclude) != 0 || o.Check != "" {
		return usageError("审阅已保存候选时只需 --name，不能重新指定快照或范围")
	}
	ctx := cmd.Context()
	_, env, _, err := a.snapshotInventory(ctx)
	if err != nil {
		return err
	}
	base, err := a.standardPath(env, o.name)
	if err != nil {
		return err
	}
	var record standardRecord
	if err := a.readStandardRecord(ctx, base+".json", &record); err != nil {
		return err
	}
	if record.Name != o.name || record.Edit.Environment != env {
		return usageError("候选名称或环境不一致")
	}
	history, err := a.standardVersion(ctx, base, record)
	if err != nil {
		return err
	}
	if history.State != "draft" {
		return a.showStandardHistory(cmd, o, history)
	}
	a.snapshotID = record.Edit.Snapshot
	trial, err := a.standardTrial(ctx, record.Edit)
	if err != nil {
		return err
	}
	p := trial.preview
	if p.PreviewDigest != record.Preview || p.StandardDigest != record.Formal || p.CandidateDigest != record.Candidate || p.Impact.Partial {
		return usageError("候选依据已变化，请重新试算")
	}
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
	fmt.Fprintf(cmd.OutOrStdout(), "待发布候选 %s  环境 %s  范围 %s  检查项 %s  目标 %s\n", p.Name, p.Environment, term.SingleLine(p.Scope), p.Check, term.SingleLine(p.Change))
	p.Before.write(cmd.OutOrStdout())
	return p.Impact.write(cmd, "table")
}
