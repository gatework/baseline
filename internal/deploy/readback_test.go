package deploy

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/baseline/remediate"
)

func mixedPlan() remediate.Plan {
	p := oneDevicePlan()
	d := &p.Devices[0]
	d.Actions = append(d.Actions, remediate.Action{
		Status: remediate.Manual, Rules: []assess.RuleID{"nac.ports"}, Subject: "interface:port1",
		Stages: []remediate.Stage{{Name: "enforce_access", Verify: "dot1x_authenticated", Commands: change.Commands("dot1x")}},
	})
	return seal(p)
}

func TestMixedPlanRequiresManualVerification(t *testing.T) {
	t.Parallel()
	for _, interrupted := range []bool{false, true} {
		name := "manual outstanding"
		if interrupted {
			name = "pending automatic write"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := mixedPlan()
			id := p.Devices[0].Device.ID
			opt, ds := harness(t, p)
			d := ds[id]
			opt.Assess = func(_ context.Context, _ remediate.DevicePlan, raw string) (Assessment, error) {
				return func(a remediate.Action, _ *remediate.Stage) (bool, error) {
					return raw == "after manual" || raw == "after" && a.Status == remediate.Ready, nil
				}, nil
			}
			normal := opt.Probe
			if interrupted {
				opt.Probe = func(ctx context.Context, r ProbeRequest) error {
					if r.Phase == "persisted" {
						return errors.New("monitor lost")
					}
					return normal(ctx, r)
				}
			}
			first, err := Run(t.Context(), p, opt)
			if err == nil || first.Status != "incomplete" || first.Devices[id].Actions[1].Status != "manual" ||
				!interrupted && first.Devices[id].Actions[0].Status != "verified" {
				t.Fatalf("incomplete automatic subset: %+v %v", first, err)
			}
			opt.VerifyOnly, opt.Origin, opt.Probe = true, first.Run, normal
			partial, err := Run(t.Context(), p, opt)
			receipt := partial.Devices[id]
			if err == nil || !receipt.Persisted || receipt.Actions[0].Status != "verified" || receipt.Actions[1].Status != "failed" {
				t.Fatalf("automatic subset not reconciled: %+v %v", receipt, err)
			}
			d.config = "after manual"
			final, err := Run(t.Context(), p, opt)
			receipt = final.Devices[id]
			if err != nil || final.Status != "complete" || receipt.Observed != evidence.DigestString(d.config) ||
				receipt.Actions[1].Status != "verified" || d.writes != 1 || d.saves != 1 {
				t.Fatalf("manual verification: %+v %v", receipt, err)
			}
		})
	}
}

func TestBlockedDeviceKeepsWholePlanIncomplete(t *testing.T) {
	t.Parallel()
	p := testPlan()
	p.Devices[1].Actions = []remediate.Action{{Status: remediate.Blocked, Reason: "missing evidence"}}
	p.Waves = p.Waves[:1]
	p = seal(p)
	opt, ds := harness(t, p)
	firstID, blockedID := p.Devices[0].Device.ID, p.Devices[1].Device.ID
	for _, verify := range []bool{false, true} {
		opt.VerifyOnly = verify
		run, err := Run(t.Context(), p, opt)
		if err == nil || run.Failure != failure.CodeIncomplete || !run.Deployment.Succeeded() ||
			run.Devices[firstID].Actions[0].Status != "verified" || run.Devices[blockedID].Actions[0].Status != "blocked" {
			t.Fatalf("verify=%v failed whole-plan accounting: %+v %v", verify, run, err)
		}
		opt.Origin = run.Run
	}
	if ds[blockedID].writes != 0 || ds[blockedID].saves != 0 || ds[firstID].writes != 1 {
		t.Fatal("blocked device or verification caused a write")
	}
}

func TestReportsEffectiveTargetsAndReadback(t *testing.T) {
	t.Parallel()
	p := oneDevicePlan()
	stage := &p.Devices[0].Actions[0].Stages[0]
	stage.Targets = []string{"192.0.2.200"}
	stage.ConfigTargets = []string{"192.0.2.200 port=123 vrf=ops"}
	p = seal(p)
	opt, _ := harness(t, p)
	normal := opt.Probe
	count := 0
	opt.Probe = func(ctx context.Context, r ProbeRequest) error {
		if r.Phase == "verify" {
			if !slices.Equal(r.ConfigTargets, stage.ConfigTargets) || !slices.Equal(r.Targets, stage.Targets) ||
				r.Observed != evidence.DigestString("after") || r.Run == "" {
				return errors.New("incomplete endpoint proof")
			}
			count++
		}
		return normal(ctx, r)
	}
	run, err := Run(t.Context(), p, opt)
	if err != nil || count == 0 {
		t.Fatalf("probe: %+v %v", run, err)
	}
	receipt := run.Devices[p.Devices[0].Device.ID]
	if receipt.Stages[0].Observed != evidence.DigestString("after") || receipt.Observed != receipt.Stages[0].Observed {
		t.Fatalf("missing stage evidence: %+v", receipt)
	}
}
