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
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/survey"
)

// show needs no configuration backup. Explicit snapshots limit the inventory,
// while the current environment, never the snapshot, supplies the standard.
func (a *app) standardInventory(ctx context.Context, filter device.Selector) (string, []device.Device, error) {
	_, env, inv, err := a.snapshotInventory(ctx)
	if err != nil {
		return "", nil, err
	}
	if inv == nil || env == "" {
		return "", nil, usageError("请用 --environment 指定当前标准所属的清单环境")
	}
	var ds []device.Device
	for _, d := range inv.All() {
		d = a.resolved.Classify(d)
		if filter.Match(d) {
			ds = append(ds, d)
		}
	}
	if len(ds) == 0 {
		return "", nil, workflow.ErrNoTargets
	}
	return env, ds, nil
}

func (a *app) showStandard(cmd *cobra.Command, filter device.Selector, rule string) error {
	ctx := cmd.Context()
	cfg, err := a.inspectionSettings(ctx)
	if err != nil {
		return err
	}
	env, ds, err := a.standardInventory(ctx, filter)
	if err != nil {
		return err
	}
	app, err := bootstrap.BuildAt(ctx, cfg, cfg.Logger, a.env.Now)
	if err != nil {
		return err
	}
	if a.snapshotID != "" {
		pinned, err := a.build(ctx)
		if err != nil {
			return err
		}
		scope, err := pinned.Runner.Select(ctx, filter)
		if err != nil {
			return err
		}
		if err := verifyStandardMembers(ds, scope.Devices(), false); err != nil {
			return err
		}
		ds = scope.Devices()
	}
	if err := app.Runner.ValidateDevices(ctx, ds); err != nil {
		return usageError("当前标准无法在所选设备上生效，请检查变量、参数或设备标签")
	}
	out := StandardShow{Environment: env, StandardDigest: app.Policy.Digest(), Devices: len(ds), Requirements: []standardRequirement{}}
	if err := a.standardGroups(ctx, &out, app, ds, rule); err != nil {
		return err
	}
	if a.json {
		return writeResult(cmd, out)
	}
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, "当前正式标准  环境 %s  %d 台  摘要 %s\n", env, len(ds), out.StandardDigest)
	for _, r := range out.Requirements {
		state := "启用"
		if !r.Requirement.Enabled {
			state = "停用"
		}
		fmt.Fprintf(w, "%s  %d 台  %s  %s  %s\n", r.Check, r.Devices, state, r.Requirement.Severity, term.SingleLine(r.Parameters))
	}
	if out.Total > len(out.Requirements) {
		fmt.Fprintf(w, "共 %d 组，已显示前 %d 组，请用 --check 或 --select 缩小范围。\n", out.Total, len(out.Requirements))
	}
	return nil
}

func (a *app) standardGroups(ctx context.Context, out *StandardShow, app *bootstrap.App, ds []device.Device, rule string) error {
	known, now := app.Catalog.IDs(), a.env.Now()
	var checks []report.Check
	for _, m := range app.Catalog.Metas() {
		if rule == "" || string(m.ID) == rule {
			checks = append(checks, bootstrap.DescribeCheck(m).Check)
		}
	}
	if len(checks) == 0 {
		return workflow.ErrUnknownCheck
	}
	seen := map[evidence.Digest]int{}
	for _, d := range ds {
		if err := ctx.Err(); err != nil {
			return err
		}
		r, err := app.Policy.Resolve(d, now, known)
		if err != nil {
			return err
		}
		dev := report.Device{Policy: report.SafePolicy(r.Policy, check.SensitiveParam), Layers: r.Layers, ParamLayers: r.ParamLayers, ParamSources: r.ParamSources, EnabledBy: r.EnabledBy, SeverityBy: r.SeverityBy, SiteParameters: r.SiteParameters}
		for _, c := range checks {
			row, err := a.standardRequirement(c, dev)
			if err != nil {
				return err
			}
			// Group on effective values before applying channel masking. A
			// transient comparison key must never appear in an assistant response.
			data, err := json.Marshal(struct {
				Row    standardRequirement
				Values map[string]any
			}{row, r.Policy.Rules[c.ID].Params})
			if err != nil {
				return runError(err)
			}
			key := evidence.DigestOf(data)
			if _, ok := seen[key]; !ok {
				seen[key] = out.Total
				out.Total++
				if len(out.Requirements) < 64 {
					row.Group = out.Total
					out.Requirements = append(out.Requirements, row)
				}
			}
			if i := seen[key]; i < len(out.Requirements) {
				out.Requirements[i].Devices++
			}
		}
	}
	return nil
}

func (e *standardEdit) recommendations(ctx context.Context, app *bootstrap.App, filter device.Selector, targets []device.Device, at time.Time) (StandardSuggestions, map[evidence.Digest]string, error) {
	options := survey.Options{MinSamples: e.MinSamples, ExactEndpoints: e.Exact}
	out := StandardSuggestions{Environment: e.Environment, StandardDigest: app.Policy.Digest(), Snapshot: e.Snapshot, MinSamples: e.MinSamples, Quorum: e.Quorum, Exact: e.Exact}
	rows, err := workflow.Project(ctx, app.Runner, filter, func(x workflow.Extracted) survey.Observation {
		return options.Measure(survey.Sample{Device: x.Device, Vendor: x.Vendor, Posture: x.Extraction.Posture, Coverage: x.Extraction.Coverage, RecommendationEligible: x.Error == "" && x.Source.RecommendationEligible(x.AssessedAt)})
	})
	if err != nil {
		return out, nil, err
	}
	s, err := options.BuildObservations(rows, e.Quorum)
	if err != nil {
		return out, nil, err
	}
	out.Devices = s.Devices
	params := map[evidence.Digest]string{}
	for _, key := range survey.Keys() {
		if key.Local || (e.Check != "" && key.Check != e.Check) {
			continue
		}
		d, ok := s.Lookup(key.Check, "global")
		if !ok {
			continue
		}
		row := standardSuggestion{Check: key.Check, Parameter: d.Param, Unsupported: d.Unsupported, NotApplicable: d.NotApplicable, Support: d.Support, Eligible: d.Eligible, Unknown: d.Unknown, Share: d.Share, Reached: d.Reached, Reason: d.Reason, Value: d.Consensus}
		if d.Reached && policy.ExactScope(e.Scope) {
			raw, err := recommendationParameters(d)
			if err != nil {
				return out, nil, err
			}
			reason, err := recommendationConflict(ctx, app, targets, at, key.Check, raw)
			if err != nil {
				return out, nil, err
			}
			if reason != "" {
				row.Reason = reason
				out.Recommendations = append(out.Recommendations, row)
				continue
			}
			row.Reference = e.recommendationDigest(key.Check, raw, out.StandardDigest)
			params[row.Reference] = raw
		} else if d.Reached {
			row.Reason = "exact_scope_required"
		}
		out.Recommendations = append(out.Recommendations, row)
	}
	if len(out.Recommendations) == 0 {
		return out, nil, usageError("该检查项不支持调查建议，请用 standard show 查看正式要求")
	}
	return out, params, nil
}

func (e *standardEdit) recommendationDigest(rule, raw string, formal evidence.Digest) evidence.Digest {
	return evidence.NewHasher("baseline/recommendation/v1").String("environment", e.Environment).
		String("snapshot", e.Snapshot).String("scope", e.Scope).String("formal", string(formal)).
		String("rule", rule).String("params", raw).Int("minimum", int64(e.MinSamples)).
		String("quorum", fmt.Sprint(e.Quorum)).Bool("exact", e.Exact).Sum()
}

// Rebind only a currently eligible suggestion that reproduces the original
// reference under the old formal policy. Never reuse the saved display text.
func (e *standardEdit) renewRecommendation(refs map[evidence.Digest]string, formal evidence.Digest) string {
	for ref, raw := range refs {
		if e.recommendationDigest(e.Check, raw, formal) == evidence.Digest(e.Recommendation) {
			return string(ref)
		}
	}
	return ""
}

func recommendationParameters(d survey.Distribution) (string, error) {
	var value any = d.Consensus
	if d.Param == "servers" || d.Param == "endpoints" {
		value = survey.Split(d.Consensus)
	}
	// A recommendation switches representation as one reviewed edit.
	// Never silently inherit the opposite representation from a lower layer.
	params := map[string]any{d.Param: value}
	if d.Param == "endpoints" {
		params["servers"] = []string{}
	} else if d.Param == "servers" && (d.Check == "ntp.servers" || d.Check == "logging.hosts") {
		params["endpoints"] = []string{}
	}
	body, err := json.Marshal(params)
	if err != nil {
		return "", runError(err)
	}
	if _, err := policy.LiteralParameters(string(body)); err != nil {
		return "", usageError("建议值无法作为固定参数，请在本机核对设备配置")
	}
	return string(body), nil
}

// Validate each effective policy, including per-site overrides and variables.
// Statistical consensus is independent from whether the change is usable.
func recommendationConflict(ctx context.Context, app *bootstrap.App, targets []device.Device, at time.Time, id, raw string) (string, error) {
	delta, err := policy.LiteralParameters(raw)
	if err != nil {
		return "", err
	}
	known := app.Catalog.IDs()
	for _, d := range targets {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		resolved, err := app.Policy.Resolve(d, at, known)
		if err != nil {
			return "", err
		}
		params := make(map[string]any)
		maps.Copy(params, resolved.Policy.Rules[assess.RuleID(id)].Params)
		maps.Copy(params, delta)
		if err := check.ValidateParams(id, params); err != nil {
			if errors.Is(err, check.ErrServerMinimum) {
				return "exclusive_minimum_conflict", nil
			}
			return "invalid_combination", nil
		}
	}
	return "", nil
}

func (a *app) suggestStandard(cmd *cobra.Command, filter device.Selector, e standardEdit) error {
	ctx := cmd.Context()
	cfg, err := a.load(ctx)
	if err != nil {
		return err
	}
	e.Environment = cfg.Environment
	app, err := bootstrap.BuildAt(ctx, cfg, cfg.Logger, a.env.Now)
	if err != nil {
		return err
	}
	var targets []device.Device
	if policy.ExactScope(e.Scope) {
		selected, err := a.standardSelection(ctx, app, filter, e.Environment)
		if err != nil {
			return err
		}
		targets = selected.Devices()
	}
	out, _, err := e.recommendations(ctx, app, filter, targets, a.env.Now())
	if err != nil {
		return err
	}
	if !a.localStandards() {
		for i := range out.Recommendations {
			out.Recommendations[i].Value = ""
		}
	}
	if a.json {
		if err := writeResult(cmd, out); err != nil {
			return err
		}
	} else {
		w := cmd.OutOrStdout()
		fmt.Fprintf(w, "建议范围 %d 台  要求至少 %d 票且占适用设备 %.1f%%\n", out.Devices, out.MinSamples, out.Quorum*100)
		for _, row := range out.Recommendations {
			fmt.Fprintf(w, "%s  支持 %d / %d  缺证 %d  %s  %s\n", row.Check, row.Support, row.Eligible, row.Unknown, term.SingleLine(row.Value), suggestionReason(row.Reason))
			if row.Reference.Valid() && a.localStandards() {
				edit := e
				edit.Check, edit.Recommendation = row.Check, string(row.Reference)
				if args := edit.stepArgs(nil); len(args) != 0 {
					fmt.Fprintf(w, textStandardPreviewStep, standardStep(e.Environment, "preview", args...))
				}
			}
		}
		if !policy.ExactScope(e.Scope) {
			fmt.Fprintln(w, "如需生成局部调整建议，请用 --select site=站点 或 --select id=设备 精确选择。")
		}
	}
	if out.ResultStatus() == "partial" {
		return errIncomplete
	}
	return nil
}

func (a *app) standardRequirement(c report.Check, dev report.Device) (standardRequirement, error) {
	id, err := bootstrap.ExportedRule(string(c.ID))
	if err != nil {
		return standardRequirement{}, err
	}
	row := standardRequirement{Check: id, Requirement: c.Requirement(dev)}
	if !a.localStandards() {
		return row, nil
	}
	_, _, params := c.Effective(dev)
	if len(params) > 0 {
		data, err := json.Marshal(params)
		if err != nil {
			return row, runError(err)
		}
		row.Parameters = string(data)
	}
	return row, nil
}

func suggestionReason(code string) string {
	switch code {
	case "exclusive_minimum_conflict":
		return "现网共识的清单少于正式最低数量，且不允许额外服务器。请补全清单后用 --params 试算。"
	case "invalid_combination":
		return "当前建议与正式要求冲突，请核对后手动试算。"
	case "insufficient_samples":
		return "支持设备不足"
	case "below_quorum":
		return "支持比例不足"
	case "no_votes":
		return "没有有效样本"
	case "exact_scope_required":
		return "需要精确指定一个站点或设备"
	default:
		return code
	}
}
