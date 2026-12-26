package deploy

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store"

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

func (d *watchedSave) Save(ctx context.Context) error {
	if err := d.check(ctx); err != nil {
		return err
	}
	return d.testDevice.Save(ctx)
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
