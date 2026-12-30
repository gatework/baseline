package cli

import (
	"context"
	"maps"

	"github.com/gatework/netops/v2/device"

	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

// A local reviewer cannot use alternative settings to supersede the
// environment's formal document. No connection or model is required.
func (a *app) checkManualScope(ctx context.Context, p remediate.Plan, inv *device.Inventory) error {
	if a.noSettings || a.runtimeEnv().Managed() && a.config != "" {
		return usageError("人工登记需使用当前环境正式设置")
	}
	cfg, err := a.inspectionSettings(ctx)
	if err != nil {
		return runError(err)
	}
	pol, err := cfg.CompiledPolicy(ctx)
	if err != nil {
		return runError(err)
	}
	if !p.StandardDigest.Valid() || p.StandardDigest != pol.Digest() {
		return rejectedReport("report_policy_mismatch", "正式标准已变化或原计划缺少标准摘要，请重新检查、审阅并签发计划")
	}
	catalog, err := cfg.CheckCatalog(ctx)
	if err != nil {
		return runError(err)
	}
	known, at := catalog.IDs(), a.env.Now()
	for _, d := range p.Devices {
		if err := ctx.Err(); err != nil {
			return err
		}
		now, ok := inv.ByAddr(d.Device.Mgmt)
		if !ok || !matchesReviewedDevice(cfg.Classify(now), d.Device) {
			return rejectedReport("report_device_mismatch", "计划设备身份或站点归属与当前清单不同，请重新审阅")
		}
		if len(d.Actions) == 0 {
			continue
		}
		resolved, err := pol.Resolve(d.Device, at, known)
		if err != nil {
			return runError(err)
		}
		dev := report.Device{Policy: report.SafePolicy(resolved.Policy, check.SensitiveParam), Layers: resolved.Layers, EnabledBy: resolved.EnabledBy}
		rules := make([]report.Check, 0, len(d.Checks))
		for _, id := range d.Checks {
			rule, ok := catalog.Lookup(id)
			if !ok {
				return rejectedReport("report_check_scope_mismatch", "计划中的检查项已不适用，请重新审阅")
			}
			rules = append(rules, bootstrap.DescribeCheck(rule.Meta()).Check)
		}
		fp, err := remediate.PolicyFingerprint(dev, rules)
		if err != nil || !d.PolicyDigest.Valid() || fp != d.PolicyDigest {
			return rejectedReport("report_policy_mismatch", "设备生效标准与计划不同，请重新检查并审阅")
		}
	}
	return nil
}

func matchesReviewedDevice(now, reviewed device.Device) bool {
	return now.ID == reviewed.ID && now.Platform == reviewed.Platform && now.Mgmt == reviewed.Mgmt &&
		now.Vendor == reviewed.Vendor && now.Name == reviewed.Name && now.Site == reviewed.Site && now.Role == reviewed.Role &&
		now.Model == reviewed.Model && now.Version == reviewed.Version && now.ExecutionOwner == reviewed.ExecutionOwner &&
		maps.Equal(now.Labels, reviewed.Labels)
}
