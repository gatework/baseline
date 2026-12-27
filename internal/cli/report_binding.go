package cli

import (
	"context"
	"errors"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

const (
	policyFormal = "formal"
	policyTrial  = "trial"
)

type reportBinding struct {
	environment string
	members     *device.Inventory
	historical  bool
	partial     bool
	unknown     bool
}

func (a *app) reportBinding(ctx context.Context, historical bool) (reportBinding, error) {
	b := reportBinding{environment: a.env.OperatorEnvironment, historical: historical}
	if b.environment == "" || historical {
		return b, nil
	}
	profile, err := a.operatorProfile(ctx)
	if err == nil && profile != nil {
		b.members, err = inventory.ReadFile(ctx, profile.Inventory)
	}
	return b, err
}

// rejectedReport keeps the original diagnostic for the operator and identifies
// the failed evidence requirement for structured clients.
func rejectedReport(code, message string) error {
	return term.WithIssue(errors.New(message), term.Issue{Code: code, Field: "report"})
}

func (b *reportBinding) check(d device.Device, environment string) error {
	return b.checkRow(d, environment, true)
}

func (b *reportBinding) checkRow(d device.Device, environment string, selected bool) error {
	if b.environment == "" {
		return nil
	}
	if environment != "" && environment != b.environment {
		return rejectedReport("report_environment_mismatch", "报告包含其他环境的设备证据")
	}
	b.unknown = b.unknown || environment == ""
	if selected && !b.historical && !currentDevice(b.members, d) {
		return rejectedReport("report_device_mismatch", "报告设备与当前清单身份不符")
	}
	return nil
}

func (b *reportBinding) validate(r *report.Report) error {
	if !b.historical && (r.PolicyBasis == policyTrial || r.PolicyDigest != "") {
		return rejectedReport("trial_report_read_only", "候选策略试算仅供历史审阅")
	}
	if b.environment == "" {
		return nil
	}
	if r.Environment != "" && r.Environment != b.environment {
		return rejectedReport("report_environment_mismatch", "报告不属于当前环境")
	}
	switch r.PolicyBasis {
	case policyFormal:
		if r.Environment == "" {
			return rejectedReport("report_environment_unknown", "正式报告缺少环境")
		}
		if r.PolicyDigest != "" {
			return rejectedReport("report_policy_invalid", "正式报告包含试算策略摘要")
		}
	case policyTrial:
		if r.Environment == "" {
			return rejectedReport("report_environment_unknown", "候选策略报告缺少环境")
		}
		if !r.PolicyDigest.Valid() {
			return rejectedReport("report_policy_invalid", "候选策略摘要无效")
		}
		if !b.historical {
			return rejectedReport("trial_report_read_only", "候选策略试算仅供历史审阅")
		}
	case "":
		if r.PolicyDigest != "" {
			return rejectedReport("report_policy_missing", "报告缺少策略用途")
		}
		if b.unknown && r.Environment == "" {
			if !b.historical {
				return rejectedReport("report_environment_unknown", "旧报告设备来源环境未知")
			}
			r.PolicyBasis = "legacy_unknown"
		} else {
			r.PolicyBasis = "legacy"
			r.Environment = b.environment
		}
	default:
		return rejectedReport("report_policy_invalid", "报告策略用途无效")
	}
	return nil
}

func (a *app) scopedReport(ctx context.Context, path string, historical bool) (report.Report, error) {
	return a.selectedReport(ctx, path, historical, func(device.Device) bool { return true })
}

func (a *app) selectedReport(ctx context.Context, path string, historical bool, keep func(device.Device) bool) (report.Report, error) {
	b, err := a.reportBinding(ctx, historical)
	if err != nil {
		return report.Report{}, err
	}
	f, err := reportInput(ctx, path)
	if err != nil {
		return report.Report{}, runError(err)
	}
	defer f.Close()
	r, err := decodeSelected(ctx, f, reportLimit(f), &b, keep)
	if err != nil {
		return report.Report{}, err
	}
	if b.partial && !historical {
		return report.Report{}, rejectedReport("incomplete_report", errReport)
	}
	return r, nil
}

func (a *app) validatePlanScope(ctx context.Context, p remediate.Plan) error {
	if a.env.OperatorEnvironment == "" {
		return nil
	}
	if p.Environment != a.env.OperatorEnvironment {
		return errors.New("计划不属于当前环境")
	}
	b, err := a.reportBinding(ctx, false)
	if err != nil {
		return err
	}
	for _, d := range p.Devices {
		if !currentDevice(b.members, d.Device) {
			return errors.New("计划设备与当前清单身份不符")
		}
	}
	return nil
}
