package deploy

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/governance"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"

	"github.com/gatework/baseline/remediate"
)

func oneDevicePlan() remediate.Plan {
	p := testPlan()
	p.Devices, p.Waves = p.Devices[:1], p.Waves[:1]
	return seal(p)
}

func failedSave(t *testing.T) (remediate.Plan, Options, *testDevice, Report) {
	t.Helper()
	p := oneDevicePlan()
	opt, ds := harness(t, p)
	id := p.Devices[0].Device.ID
	d := ds[id]
	d.failSave = true
	run, err := Run(t.Context(), p, opt)
	dr := run.Devices[id]
	if err == nil || run.Failure != failure.CodeUnconfirmed || dr == nil || dr.Persisted ||
		!dr.SaveAttempted || dr.SaveAcknowledged || d.writes != 1 || d.saves != 1 {
		t.Fatalf("expected unconfirmed save: %+v %v", run, err)
	}
	d.failSave = false
	return p, opt, d, run
}

func TestRetryNeedsExplicitUnsavedProof(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, response string
		probeErr       error
	}{
		{"legacy failure", `{"ok":false}`, nil},
		{"malformed", `{"ok":false,"persisted":false}{}`, nil},
		{"duplicated verdict", `{"ok":true,"ok":false,"persisted":false}`, nil},
		{"timeout", "", context.DeadlineExceeded},
		{"program failed", "", errors.New("operator provider unavailable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, opt, d, first := failedSave(t)
			opt.Probe = func(_ context.Context, r ProbeRequest) error {
				if r.Phase == "persisted" {
					if tc.probeErr != nil {
						return tc.probeErr
					}
					return probeResponse(r.Phase, []byte(tc.response))
				}
				return nil
			}
			retry, err := Run(t.Context(), p, opt)
			dr := retry.Devices[p.Devices[0].Device.ID]
			if err == nil || retry.Failure != failure.CodeUnconfirmed || dr.SaveAttempted || dr.Persisted ||
				dr.PreviousRun != first.Run || d.saves != 1 || d.writes != 1 {
				t.Fatalf("unknown persistence must not authorize a write: %+v %v", retry, err)
			}
		})
	}
}

type watchedSave struct {
	*testDevice
	check func(context.Context) error
}

func (d *watchedSave) SaveReviewed(ctx context.Context, digest evidence.Digest, beforeSend func(context.Context) error) (ops.SaveReceipt, error) {
	if err := d.check(ctx); err != nil {
		return ops.SaveReceipt{}, err
	}
	return d.testDevice.SaveReviewed(ctx, digest, beforeSend)
}

func TestSaveOnlyJournalsIntentAndFinalOutcome(t *testing.T) {
	t.Parallel()
	p, opt, d, first := failedSave(t)
	id := p.Devices[0].Device.ID
	var retryID string
	probe := opt.Probe
	opt.Probe = func(ctx context.Context, r ProbeRequest) error {
		if r.Origin != first.Run || r.Run == "" || r.Run == first.Run {
			return errors.New("wrong retry binding")
		}
		retryID = r.Run
		return probe(ctx, r)
	}
	native := &watchedSave{d, func(ctx context.Context) error {
		during, err := Show(ctx, opt.StateDir, retryID)
		if err != nil || len(during.Records) != 1 {
			return errors.New("no durable save intent")
		}
		rec, receipt := during.Records[0], during.Devices[id]
		if rec.Pending == nil || *rec.Pending != 0 || !slices.Equal(rec.Commands, []string{"save_only"}) ||
			!receipt.SaveOnly || !receipt.SaveAttempted || receipt.SaveAcknowledged {
			return errors.New("missing save-only intent")
		}
		return nil
	}}
	opt.Open.Open = func(ctx context.Context, _ device.Device, fn func(context.Context, Session) error) (error, error) {
		return fn(ctx, native), nil
	}
	run, err := Run(t.Context(), p, opt)
	if err != nil || run.Status != "complete" || d.writes != 1 || d.saves != 2 {
		t.Fatalf("save-only sequence: %+v %v", run, err)
	}
	outcome := run.Deployment.Waves[0].Outcomes[0]
	dr := run.Devices[id]
	if !outcome.Saved || outcome.Record.Status != apply.StatusVerified || !dr.SaveOnly || !dr.SaveAcknowledged ||
		!dr.Persisted || dr.Observed != evidence.DigestString("after") || dr.Actions[0].Status != "verified" {
		t.Fatalf("incorrect retry receipt: %+v %+v", outcome, dr)
	}
}

func TestRetryRefusesChangedMarkerUnderLease(t *testing.T) {
	t.Parallel()
	p, opt, d, _ := failedSave(t)
	opt.Open.Open = func(ctx context.Context, dev device.Device, fn func(context.Context, Session) error) (error, error) {
		files, err := store.OpenExisting(opt.StateDir)
		if err != nil {
			return err, nil
		}
		if err := files.Remove("pending/" + store.Name(dev.Mgmt.String()) + ".json"); err != nil {
			return err, nil
		}
		return fn(ctx, d), nil
	}
	run, err := Run(t.Context(), p, opt)
	if err == nil || run.Failure != failure.CodeUnconfirmed || d.saves != 1 || d.writes != 1 {
		t.Fatalf("used stale marker: %+v %v", run, err)
	}
}

type unconfirmedSave struct{ *testDevice }

func (d unconfirmedSave) SaveReviewed(ctx context.Context, digest evidence.Digest, beforeSend func(context.Context) error) (ops.SaveReceipt, error) {
	if err := d.CheckSave(ctx, digest); err != nil {
		return ops.SaveReceipt{}, err
	}
	if err := beforeSend(ctx); err != nil {
		return ops.SaveReceipt{}, err
	}
	d.saves++
	return ops.SaveReceipt{Attempted: true, Sent: true, Uncertain: true}, nil
}

func TestV2GateAndSaveProof(t *testing.T) {
	t.Run("inventory denial", func(t *testing.T) {
		p := oneDevicePlan()
		opt, _ := harness(t, p)
		opt.Open.Authorize = func(device.Device) error { return errors.New("inventory changed") }
		opt.Open.Open = func(context.Context, device.Device, func(context.Context, Session) error) (error, error) {
			t.Error("opened unauthorized device")
			return nil, nil
		}
		r, err := Run(t.Context(), p, opt)
		if err == nil || len(r.Deployment.Denied) != 1 {
			t.Fatalf("missing denial: %v (%v)", r.Deployment.Denied, err)
		}
	})
	t.Run("nil error is insufficient", func(t *testing.T) {
		p := testPlan()
		opt, ds := harness(t, p)
		opt.Open.Open = func(ctx context.Context, d device.Device, run func(context.Context, Session) error) (error, error) {
			return run(ctx, unconfirmedSave{ds[d.ID]}), nil
		}
		r, err := Run(t.Context(), p, opt)
		first := r.Devices[p.Devices[0].Device.ID]
		if err == nil || r.Deployment.Gate == nil || !r.Deployment.Gate.Allowed || !first.SaveAttempted ||
			first.SaveAcknowledged || first.Persisted || ds[p.Devices[1].Device.ID].writes != 0 {
			t.Fatalf("missing save evidence advanced deployment: %v (%v)", first, err)
		}
	})
}

func TestReviewedSaveBlocksProcedureDriftBeforeWrites(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		policy int
		digest evidence.Digest
		opens  int
	}{
		{"missing policy", 0, fakeProcedure(), 0},
		{"unknown policy", 2, fakeProcedure(), 0},
		{"missing procedure", 1, "", 0},
		{"changed procedure", 1, evidence.DigestString("previous dialogue"), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := oneDevicePlan()
			original := p.Digest
			p.SavePolicy = tc.policy
			p.Devices[0].SaveProcedure = tc.digest
			p = seal(p)
			if p.Digest == original {
				t.Fatal("review digest did not bind persistence")
			}
			opt, devices := harness(t, p)
			deviceState := devices[p.Devices[0].Device.ID]
			open := opt.Open.Open
			opened := 0
			opt.Open.Open = func(ctx context.Context, d device.Device, fn func(context.Context, Session) error) (error, error) {
				opened++
				return open(ctx, d, fn)
			}
			result, err := Run(t.Context(), p, opt)
			if err == nil || opened != tc.opens || deviceState.writes != 0 || deviceState.saves != 0 || result.Status == "complete" {
				t.Fatalf("invalid save review reached writes: status=%q opens=%d writes=%d saves=%d err=%v", result.Status, opened, deviceState.writes, deviceState.saves, err)
			}
		})
	}
}

func TestGovernanceCapsWholePlanBeforeFirstWave(t *testing.T) {
	t.Parallel()
	p := testPlan()
	opts, devices := harness(t, p)
	opts.Policy = governance.Policy{MaxDevices: map[governance.Class]int{governance.ClassNormal: 1}}
	r, err := Run(t.Context(), p, opts)
	if err == nil || r.Deployment.Gate == nil || r.Deployment.Gate.Allowed {
		t.Fatalf("expected independent gate refusal: %v, %+v", err, r.Deployment.Gate)
	}
	for _, d := range devices {
		if d.writes != 0 || d.saves != 0 {
			t.Fatal("over-limit plan reached device")
		}
	}
}
