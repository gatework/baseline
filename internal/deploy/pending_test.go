package deploy

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"
)

type lostAck struct{ *testDevice }

func (d *lostAck) Apply(ctx context.Context, lines []change.Command) (Ack, error) {
	if _, err := d.testDevice.Apply(ctx, lines); err != nil {
		return Ack{}, err
	}
	return Ack{}, errors.New("interrupted after send")
}

func TestLostACKDoesNotAdoptUnboundReadback(t *testing.T) {
	t.Parallel()
	p := oneDevicePlan()
	opt, ds := harness(t, p)
	opt.StateDir = filepath.Join(t.TempDir(), "environments", "lab", "data", "changes", "baseline")
	id := p.Devices[0].Device.ID
	d := ds[id]
	opt.Open.Open = func(ctx context.Context, _ device.Device, fn func(context.Context, Session) error) (error, error) {
		return fn(ctx, &lostAck{d}), nil
	}
	first, err := Run(t.Context(), p, opt)
	if err == nil || d.config != "after" || first.Devices[id].Actions[0].Status != "failed" {
		t.Fatalf("device changed without acknowledgement: %+v %v", first, err)
	}
	d.saved = true
	opt.VerifyOnly, opt.Origin = true, first.Run
	check, err := Run(t.Context(), p, opt)
	dr := check.Devices[id]
	if err == nil || check.Failure != failure.CodeUnconfirmed || dr.Persisted || dr.Recovery != nil ||
		dr.Observed != evidence.DigestString("after") {
		t.Fatalf("adopted unbound state: %+v %v", check, err)
	}
	opt.VerifyOnly, opt.Origin = false, ""
	if _, err := Run(t.Context(), p, opt); err == nil || d.writes != 1 || d.saves != 0 {
		t.Fatalf("repeated an interrupted write: %v", err)
	}
}

func TestInvalidMarkerNeverOpensDevice(t *testing.T) {
	t.Parallel()
	p := oneDevicePlan()
	opt, _ := harness(t, p)
	files, err := store.Open(opt.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	path := "pending/" + store.Name(p.Devices[0].Device.Mgmt.String()) + ".json"
	opened := false
	opt.Open.Open = func(context.Context, device.Device, func(context.Context, Session) error) (error, error) {
		opened = true
		return errors.New("unexpected session"), nil
	}
	for _, body := range []string{"{}", "null", `{"run":"missing_plan"}`, `{"plan":"","run":""}{}`} {
		if _, err := files.Write(t.Context(), path, []byte(body)); err != nil {
			t.Fatal(err)
		}
		run, err := Run(t.Context(), p, opt)
		if err == nil || run.Failure != failure.CodeStorage || opened {
			t.Fatalf("accepted invalid marker: %+v %v", run, err)
		}
	}
}

func TestHistoricalPlanIsReadOnly(t *testing.T) {
	t.Parallel()
	p := oneDevicePlan()
	p.Schema = 1
	p.Devices[0].Actions[0].Qualification = ""
	p = seal(p)
	opt, ds := harness(t, p)
	rejected, err := Run(t.Context(), p, opt)
	if err == nil || rejected.Run != "" {
		t.Fatalf("historical plan admitted for execution: %+v %v", rejected, err)
	}
	ctx := t.Context()
	files, err := store.Open(opt.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := journal.StartAttempt(ctx, files.Root(), p.Digest)
	if err != nil {
		t.Fatal(err)
	}
	old := Report{Operation: "apply", Run: attempt.ID, Plan: p.Digest, Status: "incomplete"}
	if _, err := files.WriteJSON(ctx, reportPath(files.Root(), old.Run), old); err != nil {
		t.Fatal(err)
	}
	d := ds[p.Devices[0].Device.ID]
	d.config, d.saved = "after", true
	opt.VerifyOnly, opt.Origin = true, attempt.ID
	r, err := Run(ctx, p, opt)
	if err != nil || r.Status != "complete" || d.writes != 0 || d.saves != 0 {
		t.Fatalf("historical verification: %+v %v", r, err)
	}
}

type retryJournal struct{ err error }

func (j *retryJournal) Write(context.Context, apply.Record) error { return j.err }

func TestJournalFailureRetainsPendingUntilReconciled(t *testing.T) {
	t.Parallel()
	p, opt, _, prev := failedSave(t)
	ctx := t.Context()
	files, err := store.OpenExisting(opt.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	s := &stageSession{files: files, d: p.Devices[0], plan: p.Digest, reconciled: true}
	s.pending, err = s.readPending(ctx)
	if err != nil || s.pending.Run != prev.Run {
		t.Fatalf("missing original write: %+v %v", s.pending, err)
	}
	sink := &retryJournal{err: errors.New("sync failed")}
	j := deviceJournal{sink: sink, session: s}
	rec := apply.Record{Status: apply.StatusSatisfied}
	if err := j.Write(ctx, rec); !errors.Is(err, sink.err) {
		t.Fatalf("dropped journal failure: %v", err)
	}
	if m, err := s.readPending(ctx); err != nil || m.Run != prev.Run {
		t.Fatalf("premature release: %+v %v", m, err)
	}
	sink.err = nil
	if err := j.Write(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if m, err := s.readPending(ctx); err != nil || m.Run != "" {
		t.Fatalf("marker still active: %+v %v", m, err)
	}
}

func TestFinalizationCannotReplaceSkippedSave(t *testing.T) {
	t.Parallel()
	p := oneDevicePlan()
	opt, ds := harness(t, p)
	files, err := store.Open(opt.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	d := p.Devices[0]
	s := &stageSession{files: files, d: d, run: "test", receipt: &DeviceReceipt{ConfigVerified: true, BusinessVerified: true}}
	dial := batchDialer{open: opt.Open, devices: map[string]*stageSession{d.Device.ID: s}}
	// The callback can return nil after a journal failure. Even if Finalize
	// subsequently publishes a verified record, Save never took place.
	opErr, closeErr := dial.Open(t.Context(), d.Device, func(context.Context, ops.Session) error { return nil })
	if failure.Primary(opErr) != failure.CodeUnconfirmed || closeErr != nil || ds[d.Device.ID].saves != 0 {
		t.Fatalf("unverified persistence did not stop the wave: %v %v", opErr, closeErr)
	}
}
