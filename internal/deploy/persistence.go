package deploy

import (
	"context"
	"errors"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
)

func (s *stageSession) CheckSave(ctx context.Context, digest evidence.Digest) error {
	if !digest.Valid() || s.d.SaveProcedure != digest {
		return failure.New(failure.CodeDrifted, "deploy: save review")
	}
	return s.native.CheckSave(ctx, digest)
}

// SaveReviewed runs after netops verifies the native change. A save-only attempt has
// already issued its one journaled command and verified persistence in read.
func (s *stageSession) SaveReviewed(ctx context.Context, digest evidence.Digest, beforeSend func(context.Context) error) (ops.SaveReceipt, error) {
	if err := s.CheckSave(ctx, digest); err != nil {
		return s.saveReceipt, err
	}
	if err := beforeSend(ctx); err != nil {
		return s.saveReceipt, err
	}
	err := s.persist(ctx)
	receipt := s.saveReceipt
	receipt.StartupVerified = s.receipt.Persisted
	return receipt, err
}

func (s *stageSession) persist(ctx context.Context) error {
	if s.opt.VerifyOnly {
		return s.stop("read-only attempt cannot persist")
	}
	if s.receipt.SaveOnly {
		if !s.receipt.SaveAcknowledged || !s.receipt.Persisted {
			return s.unconfirmed("save-only recovery not verified")
		}
		return nil
	}
	if err := s.saveRunning(ctx); err != nil {
		return err
	}
	if err := s.probe(ctx, "persisted", nil); err != nil {
		return failure.Wrap(failure.CodeUnconfirmed, "deploy: startup not confirmed", err)
	}
	return s.finish(ctx)
}

func (s *stageSession) unconfirmed(reason string) error {
	return failure.Wrap(failure.CodeUnconfirmed, "deploy: persistence", s.stop(reason))
}

func (s *stageSession) saveRunning(ctx context.Context) error {
	r := s.receipt
	if s.opt.VerifyOnly || !r.ConfigVerified || (r.BusinessRequired && !r.BusinessVerified) || r.SaveAttempted {
		return s.stop("persistence requested without verification or already attempted")
	}
	if !s.boundPending() {
		return s.unconfirmed("pending write does not match verified configuration")
	}
	config, err := s.native.Config(ctx)
	if err != nil || config == "" || !s.same(ctx, config) {
		return s.unconfirmed("running configuration changed before save")
	}
	if s.committed {
		// The acknowledged native commit is itself the persistence
		// command. Never issue an extra save on this platform.
		s.saveReceipt = ops.SaveReceipt{Attempted: true, Sent: true, Confirmed: true}
		return nil
	}
	if err := s.probe(ctx, "save_owned", nil); err != nil {
		return failure.Wrap(failure.CodeUnconfirmed, "deploy: save ownership unconfirmed", err)
	}
	// Also journal the ordinary save: the native ACK may be lost independently
	// of the ACK for the final configuration stage.
	r.SaveAttempted = true
	if err := s.record(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.saveReceipt, err = ops.ConfirmSave(ctx, s.native, s.d.SaveProcedure)
	if err != nil || !s.saveReceipt.Sent || !s.saveReceipt.Confirmed || s.saveReceipt.Uncertain {
		return s.unconfirmed("persistence unconfirmed")
	}
	r.SaveAcknowledged = true
	return s.record(ctx)
}

func (s *stageSession) boundPending() bool {
	return s.pending.Plan == s.plan && s.pending.Observed.Valid() && s.pending.Observed == s.observed
}

// reconcilePersistence never writes to a device. Only an explicit negative
// attestation may allow netops to start a separately journaled save-only write.
func (s *stageSession) reconcilePersistence(ctx context.Context) error {
	if s.pending.Plan != "" && !s.boundPending() {
		return s.unconfirmed("pending write does not match current readback")
	}
	probeErr := s.probe(ctx, "persisted", nil)
	if probeErr == nil {
		return s.finish(ctx)
	}
	if !errors.Is(probeErr, ErrNotPersisted) || s.opt.VerifyOnly || s.retry.Plan == "" || s.receipt.SaveAttempted {
		return failure.Wrap(failure.CodeUnconfirmed, "deploy: persistence not confirmed", probeErr)
	}
	if err := s.checkSaveRetry(ctx); err != nil {
		return err
	}
	if err := s.native.PreflightStages(ctx, nil); err != nil {
		return s.stop("native save preflight denied")
	}
	s.receipt.Problem = ""
	s.allowSaveOnly = true
	return nil
}

// Require the entire automatic stage sequence, including its final observed
// digest, before considering the original write suitable for a save retry.
func (s *stageSession) checkSaveRetry(ctx context.Context) error {
	if !s.boundPending() || s.pending.Run != s.retry.Run || s.pending.Observed != s.retry.Observed ||
		(s.pending.Committed != nil && *s.pending.Committed) {
		return s.unconfirmed("save-only retry does not match previous execution")
	}
	var prev DeviceReceipt
	if err := s.files.ReadJSON(ctx, "runs/"+s.pending.Run+"/devices/"+store.Name(s.d.Device.ID)+".json", 0, &prev); err != nil {
		return failure.Wrap(failure.CodeStorage, "deploy: previous device receipt", err)
	}
	if len(prev.Stages) != len(s.steps) || prev.Observed != s.observed {
		return s.unconfirmed("missing original acknowledgement or observed digest")
	}
	for i, k := range s.steps {
		stage := prev.Stages[i]
		want := s.d.Actions[k.action].Stages[k.stage]
		if stage.Action != k.action || stage.Stage != k.stage || !stage.ConfigVerified || stage.Ack.Committed ||
			stage.Ack.Accepted != len(want.Commands) || (i+1 == len(s.steps) && stage.Observed != s.observed) {
			return s.unconfirmed("original acknowledgement does not match reviewed stages")
		}
	}
	return nil
}

func (s *stageSession) finish(ctx context.Context) error {
	if s.pending.Plan != "" && !s.boundPending() {
		return s.unconfirmed("pending write does not match current readback")
	}
	s.receipt.Persisted = true
	s.receipt.markVerified()
	if err := s.record(ctx); err != nil {
		return err
	}
	if s.pending.Plan != "" {
		if len(s.receipt.Stages) > 0 {
			// Ordinary Save runs after the durable netops verification.
			return s.clearPending(ctx)
		}
		s.reconciled = true
	}
	return nil
}
