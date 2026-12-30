package bootstrap

import (
	"context"
	"errors"
	"slices"

	"github.com/gatework/net-connector/driver"
	drivers "github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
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
		if saved.StandardDigest != "" && (a.Policy == nil || saved.StandardDigest != a.Policy.Digest()) {
			return remediate.Plan{}, errors.New("正式策略版本已变化，请重新检查并审阅问题范围")
		}
		s, err = s.Reviewed(saved.Devices, sel)
		if err != nil {
			return remediate.Plan{}, err
		}
	}
	plan, err := remediate.BuildStream(ctx, saved, targets, repairvendor.Render, func(visit func(report.Device, *baseline.Posture, []report.Check) error) error {
		return a.Runner.ReviewEach(ctx, s, ids, visit)
	})
	if err != nil {
		return remediate.Plan{}, err
	}
	return plan.WithPersistence(reviewProcedure)
}

// LiveAssessment binds readback checks to the operator's inventory and effective policy.
func (a *App) LiveAssessment(selection workflow.Selection) deploy.AssessFunc {
	return func(ctx context.Context, d remediate.DevicePlan, body string) (deploy.Assessment, error) {
		rep, posture, err := a.Runner.LiveReport(ctx, selection, d.Device, d.Checks, body)
		if err != nil {
			return nil, err
		}
		current := rep.Devices[0]
		fingerprint, err := remediate.PolicyFingerprint(current, rep.Checks)
		if err != nil {
			return nil, err
		}
		if current.Error != "" || posture == nil || posture.Version != d.Version || current.Vendor != d.Vendor || fingerprint != d.PolicyDigest {
			return nil, errors.New("baseline: live evidence or effective policy differs from reviewed scope")
		}
		state, err := remediate.StateFingerprint(ctx, d.Device, posture.Config)
		if err != nil {
			return nil, err
		}
		sameSource := current.Source.Digest == d.SourceDigest || state == d.StateDigest
		return func(action remediate.Action, stage *remediate.Stage) (bool, error) {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			return assessAction(current, posture, sameSource, action, stage)
		}, nil
	}
}

func assessAction(current report.Device, posture *baseline.Posture, sameSource bool, action remediate.Action, stage *remediate.Stage) (bool, error) {
	if !current.Coverage.Complete(action.Requires...) {
		return false, errors.New("baseline: incomplete resource evidence")
	}
	for _, id := range action.Rules {
		status := current.Status(id)
		if current.RuleIncomplete(id) || (status != report.StatusPass && status != report.StatusFail) {
			return false, errors.New("baseline: rule is no longer actionable")
		}
	}
	if !repairvendor.SourceACLVerified(current, posture, action) {
		return false, errors.New("baseline: reviewed management source ACL no longer proves the authorized access")
	}
	if !repairvendor.WiredPathVerified(posture, action) {
		return false, errors.New("baseline: reviewed wired authentication path no longer resolves to a keyed RADIUS server")
	}
	if stage != nil {
		return monitoringTargetsPresent(posture, *stage), nil
	}
	done := action.Satisfied(current, posture)
	if done {
		for _, st := range action.Stages {
			if st.Monitoring() && !monitoringTargetsPresent(posture, st) {
				done = false
				break
			}
		}
	}
	if !done && sameSource && !action.Actionable(current, posture) {
		return false, errors.New("baseline: reviewed resource no longer has an open finding")
	}
	return done, nil
}

// A receiver introduced by an earlier stage must be observable before retirement.
func monitoringTargetsPresent(p *baseline.Posture, st remediate.Stage) bool {
	ntp := st.Verify == "ntp_sync"
	targets := st.ReviewedEndpoints()
	if len(targets) == 0 || !st.Monitoring() {
		return false
	}
	servers, source := p.Logging.Hosts, p.Logging.Source
	if ntp {
		servers, source = p.Time.NTP, p.Time.Source
	}
	counts := make(map[string]int, len(servers))
	for _, srv := range servers {
		if (st.Name == "replace_slot_1" && srv.Rank != baseline.RankPrimary) || (st.Name == "replace_slot_2" && srv.Rank != baseline.RankSecondary) {
			continue
		}
		counts[check.EndpointOf(srv, ntp, source).String()]++
	}
	for _, target := range targets {
		if counts[target] != 1 {
			return false
		}
	}
	return true
}

// RepairCapability describes one inventory platform and baseline check.
type RepairCapability struct {
	Platform       string                       `json:"platform"`
	Rule           assess.RuleID                `json:"rule"`
	Audit          bool                         `json:"audit"`
	Script         bool                         `json:"script"`
	Deploy         bool                         `json:"deploy"`
	Readback       bool                         `json:"readback"`
	Qualifications []repairvendor.Qualification `json:"qualifications,omitempty"`
}

// RepairCapabilities reports declared support. Scripts always require complete per-device evidence.
func RepairCapabilities(checks []assess.Meta) []RepairCapability {
	reg := vendors.New(nil)
	registry := drivers.Builtin()
	var out []RepairCapability
	for _, platform := range []string{"h3c", "h3c_wireless", "cisco_nxos", "cisco_ios", "centec", "hillstone", "palo_alto", "radware"} {
		x, ok := reg.For(device.Device{Vendor: platform}, "")
		if !ok {
			continue
		}
		drv, lookupErr := registry.Lookup(platform)
		canRead := false
		if lookupErr == nil {
			_, err := driver.ReadConfigPlan(drv)
			canRead = err == nil
		}
		facets := append(slices.Clone(x.Facets()), evidence.Dimension("dialect."+x.Vendor()))
		for _, m := range checks {
			canAudit := !slices.ContainsFunc(m.Requires, func(d evidence.Dimension) bool { return !slices.Contains(facets, d) })
			row := RepairCapability{Platform: platform, Rule: m.ID, Audit: canAudit, Readback: canAudit && canRead}
			if canAudit {
				row.Script, row.Qualifications = repairvendor.Capability(platform, m.ID)
				row.Deploy = row.Readback && row.Script && len(row.Qualifications) > 0
			}
			out = append(out, row)
		}
	}
	return out
}

// ScriptContext describes the device view expected by exported commands.
func ScriptContext(platform string) string { return repairvendor.ScriptContext(platform) }

// ValidateWriteScope checks the release's hardware qualifications again at
// execution, including plans issued by another version on this workstation.
func ValidateWriteScope(p remediate.Plan) error {
	if p.Schema != remediate.PlanSchema {
		return errors.New("旧计划仅可审阅或复验，请重新生成计划")
	}
	for _, d := range p.Devices {
		for _, a := range d.Actions {
			if a.Status == remediate.Ready && !repairvendor.Qualified(d, a) {
				return errors.New("设备及动作缺少有效的实机验收记录，请重新生成计划")
			}
		}
	}
	return nil
}

// Capabilities lists the selected policy's platform coverage. It needs no
// inventory, configuration snapshot, credentials or device session.
func Capabilities(ctx context.Context, policy Policy) ([]RepairCapability, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg := Config{Policy: policy}
	catalog, err := cfg.CheckCatalog(ctx)
	if err != nil {
		return nil, err
	}
	return RepairCapabilities(catalog.Metas()), nil
}
