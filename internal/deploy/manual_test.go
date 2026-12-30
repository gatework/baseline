package deploy

import (
	"sync"
	"testing"

	"github.com/gatework/baseline/remediate"
)

func manualTestPlan() remediate.Plan {
	p := oneDevicePlan()
	p.Devices[0].Actions[0].Status = remediate.Manual
	p.Devices[0].Actions[0].Qualification = ""
	p.Waves = nil
	return seal(p)
}

func TestRegisterManualAndVerify(t *testing.T) {
	t.Parallel()
	ctx, p := t.Context(), manualTestPlan()
	opt, ds := harness(t, p)
	id := p.Devices[0].Device.ID
	d := ds[id]
	r, err := RegisterManual(ctx, p, opt.StateDir, "operator", "CHG-42", p.Digest)
	if err != nil || r.Status != Registered || r.Run == "" || r.Operation != ManualRegistration || r.Plan != p.Digest || !r.outstanding() || len(r.Records) != 0 || len(r.Deployment.Waves) != 0 {
		t.Fatalf("registration: %+v %v", r, err)
	}
	got, err := Show(ctx, opt.StateDir, r.Run)
	if err != nil || !got.VerificationSource() || got.Ticket != "CHG-42" || got.Actor != "operator" || got.Devices[id].Actions[0].Status != "manual" {
		t.Fatalf("stored registration: %+v %v", got, err)
	}
	got.Status = "incomplete"
	if got.VerificationSource() {
		t.Fatal("failed registration authorized verification")
	}
	d.config, d.saved = "after", true
	opt.VerifyOnly, opt.Origin = true, r.Run
	checked, err := Run(ctx, p, opt)
	if err != nil || checked.Status != "complete" || checked.Origin != r.Run || checked.Run == r.Run || checked.VerificationSource() || d.writes != 0 || d.saves != 0 {
		t.Fatalf("verification: %+v %v", checked, err)
	}
	if prior, err := Show(ctx, opt.StateDir, r.Run); err != nil || prior.Status != Registered || !prior.outstanding() {
		t.Fatal("verification changed original registration", prior, err)
	}
	opt.Origin = checked.Run
	if _, err := Run(ctx, p, opt); err == nil {
		t.Fatal("chained verification")
	}
}

func TestRegisterManualRejectsOtherScopes(t *testing.T) {
	t.Parallel()
	p := manualTestPlan()
	for _, auth := range [][3]string{{"", "CHG-42", p.Digest}, {"operator", "", p.Digest}, {"operator", "TICKET_ID", p.Digest}, {"operator", "CHG-42", "wrong"}} {
		if r, err := RegisterManual(t.Context(), p, t.TempDir(), auth[0], auth[1], auth[2]); err == nil || r.Run != "" {
			t.Fatal("invalid actor, ticket or digest accepted")
		}
	}
	for _, status := range []remediate.Status{remediate.Ready, remediate.Blocked, remediate.NotApplicable, remediate.Manual} {
		p := manualTestPlan()
		p.Devices[0].Actions = append(p.Devices[0].Actions, remediate.Action{Status: status})
		if ManualOnly(p) {
			t.Fatalf("accepted unreviewable or mixed plan: %s", status)
		}
	}
	for _, p := range []remediate.Plan{testPlan(), seal(remediate.Plan{Schema: remediate.PlanSchema, SavePolicy: 1})} {
		if r, err := RegisterManual(t.Context(), p, t.TempDir(), "operator", "CHG-42", p.Digest); err == nil || r.Run != "" {
			t.Fatal("unexpected attempt", r, err)
		}
	}
}

func TestRegisterManualConcurrentRetries(t *testing.T) {
	t.Parallel()
	ctx, p, root := t.Context(), manualTestPlan(), t.TempDir()
	var wg sync.WaitGroup
	var runs [4]string
	for i := range runs {
		wg.Go(func() {
			r, err := RegisterManual(ctx, p, root, "operator", "CHG-42", p.Digest)
			if err != nil || r.Status != Registered || r.Run == "" {
				t.Errorf("registration: %+v %v", r, err)
			}
			runs[i] = r.Run
		})
	}
	wg.Wait()
	for _, run := range runs {
		if run != runs[0] {
			t.Fatalf("concurrent retries: %v", runs)
		}
	}
	if _, err := RegisterManual(ctx, p, root, "other", "CHG-42", p.Digest); err == nil {
		t.Fatal("different receiver accepted same ticket")
	}
	if r, err := RegisterManual(ctx, p, root, "operator", "CHG-43", p.Digest); err != nil || r.Run == runs[0] {
		t.Fatal("other ticket reused an existing attempt", err)
	}
}
