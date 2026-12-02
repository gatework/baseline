package bootstrap

import (
	"context"
	"errors"
	"slices"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/internal/repairvendor"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/vendors"
)

// Remediation plans changes using one inventory scan and the same models as the assessment.
func (a *App) Remediation(ctx context.Context, sel device.Selector, ids []assess.RuleID, saved *report.Report, targets remediate.Targets) (remediate.Plan, error) {
	s, err := a.Runner.Select(ctx, sel)
	if err != nil {
		return remediate.Plan{}, err
	}
	if saved != nil {
		s, err = s.Reviewed(saved.Devices, sel)
		if err != nil {
			return remediate.Plan{}, err
		}
	}
	fresh, models, err := a.Runner.ReviewInputs(ctx, s, ids)
	if err != nil {
		return remediate.Plan{}, err
	}
	return remediate.BuildContext(ctx, saved, fresh, models, repairvendor.Render, targets)
}

// LiveAssessment binds readback checks to the operator's inventory and effective policy.
func (a *App) LiveAssessment(selection workflow.Selection) deploy.AssessFunc {
	return func(ctx context.Context, d remediate.DevicePlan, action remediate.Action, body string) (bool, error) {
		rep, posture, err := a.Runner.LiveReport(ctx, selection, d.Device, d.Checks, body)
		if err != nil {
			return false, err
		}
		current := rep.Devices[0]
		fingerprint, err := remediate.PolicyFingerprint(current, rep.Checks)
		if err != nil {
			return false, err
		}
		if current.Error != "" || posture == nil || posture.Version != d.Version || current.Vendor != d.Vendor || fingerprint != d.PolicyDigest || !current.Coverage.Complete(action.Requires...) {
			return false, errors.New("baseline: live evidence or effective policy differs from reviewed scope")
		}
		for _, id := range action.Rules {
			status := current.Status(id)
			if status != report.StatusPass && status != report.StatusFail {
				return false, errors.New("baseline: rule is no longer actionable")
			}
		}
		if !repairvendor.SourceACLVerified(current, posture, action) {
			return false, errors.New("baseline: reviewed management source ACL no longer proves the authorized access")
		}
		if !repairvendor.WiredPathVerified(posture, action) {
			return false, errors.New("baseline: reviewed wired authentication path no longer resolves to a keyed RADIUS server")
		}
		done := action.Satisfied(current, posture)
		state, err := remediate.StateFingerprint(ctx, d.Device, posture.Config)
		if err != nil {
			return false, err
		}
		sameSource := current.Source.Digest == d.SourceDigest || state == d.StateDigest
		if !done && sameSource && !action.Actionable(current, posture) {
			return false, errors.New("baseline: reviewed resource no longer has an open finding")
		}
		return done, nil
	}
}

// RepairCapability describes one inventory platform and baseline check.
type RepairCapability struct {
	Platform string        `json:"platform"`
	Rule     assess.RuleID `json:"rule"`
	Audit    bool          `json:"audit"`
	Script   bool          `json:"script"`
	Deploy   bool          `json:"deploy"`
	Readback bool          `json:"readback"`
}

// RepairCapabilities reports declared support. Scripts always require complete per-device evidence.
func RepairCapabilities(checks []assess.Meta) []RepairCapability {
	reg := vendors.New(nil)
	var out []RepairCapability
	for _, platform := range []string{"h3c", "h3c_wireless", "cisco_nxos", "cisco_ios", "centec", "hillstone", "palo_alto", "radware"} {
		x, _ := reg.For(device.Device{Vendor: platform}, "")
		facets := append(slices.Clone(x.Facets()), evidence.Dimension("dialect."+x.Vendor()))
		for _, m := range checks {
			canAudit := !slices.ContainsFunc(m.Requires, func(d evidence.Dimension) bool { return !slices.Contains(facets, d) })
			status := repairvendor.Capability(platform, m.ID)
			script := canAudit && (status == remediate.Ready || status == remediate.Manual)
			out = append(out, RepairCapability{platform, m.ID, canAudit, script, canAudit && status == remediate.Ready, canAudit})
		}
	}
	return out
}

// ScriptContext describes the device view expected by exported commands.
func ScriptContext(platform string) string { return repairvendor.ScriptContext(platform) }
