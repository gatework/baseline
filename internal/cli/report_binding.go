package cli

import (
	"context"
	"errors"

	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/inventory"
)

const (
	policyFormal = "formal"
	policyTrial  = "trial"
)

type reportBinding struct {
	environment string
	members     *device.Inventory
	historical  bool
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

func (b *reportBinding) check(d device.Device, environment string) error {
	if b.environment == "" {
		return nil
	}
	if environment != "" && environment != b.environment {
		return errors.New("报告包含其他环境的设备证据")
	}
	b.unknown = b.unknown || environment == ""
	if !b.historical && !currentDevice(b.members, d) {
		return errors.New("报告设备与当前清单身份不符")
	}
	return nil
}

func (b *reportBinding) validate(r *report.Report) error {
	if b.environment == "" {
		return nil
	}
	if r.Environment != "" && r.Environment != b.environment {
		return errors.New("报告不属于当前环境")
	}
	switch r.PolicyBasis {
	case policyFormal:
		if r.Environment == "" || r.PolicyDigest != "" {
			return errors.New("正式报告缺少环境或包含试算策略摘要")
		}
	case policyTrial:
		if !b.historical || !r.PolicyDigest.Valid() || r.Environment == "" {
			return errors.New("候选策略试算仅供历史审阅")
		}
	case "":
		if r.PolicyDigest != "" {
			return errors.New("报告缺少策略用途")
		}
		if b.unknown && r.Environment == "" {
			if !b.historical {
				return errors.New("旧报告设备来源环境未知")
			}
			r.PolicyBasis = "legacy_unknown"
		} else {
			r.PolicyBasis = "legacy"
			r.Environment = b.environment
		}
	default:
		return errors.New("报告策略用途无效")
	}
	return nil
}

func (a *app) scopedReport(ctx context.Context, path string, historical bool) (report.Report, error) {
	r, err := readReport(path)
	if err != nil {
		return report.Report{}, err
	}
	b, err := a.reportBinding(ctx, historical)
	if err != nil {
		return report.Report{}, err
	}
	for _, d := range r.Devices {
		if err := b.check(d.Device, d.Source.Environment); err != nil {
			return report.Report{}, err
		}
	}
	if err := b.validate(&r); err != nil {
		return report.Report{}, err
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
