package deploy

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
)

// A read may reconcile an earlier write (or confirm an exact restore). Keep
// the marker until both the reconciliation receipt and final netops record
// have reached durable storage. A failed journal write may be retried by
// apply.Finalize, without executing any more device commands.
type deviceJournal struct {
	sink    apply.Journal
	session *stageSession
}

func (j deviceJournal) Write(ctx context.Context, rec apply.Record) error {
	if err := j.sink.Write(ctx, rec); err != nil {
		return err
	}
	// A verified restore or a manual item still outstanding is a failed
	// read-only precheck even when the automatic write is fully reconciled.
	partial := j.session.opt.VerifyOnly && rec.Status == apply.StatusFailed && rec.Stage == apply.StagePrecheck
	if j.session.reconciled && !rec.Unconfirmed && (rec.Status.Success() || partial) {
		return j.session.clearPending(ctx)
	}
	return nil
}

func (s *stageSession) clearPending(ctx context.Context) error {
	m, err := s.readPending(ctx)
	if err != nil {
		return err
	}
	if m.Plan != s.plan || m.Run != s.pending.Run || m.Observed != s.pending.Observed {
		return s.unconfirmed("pending execution changed during reconciliation")
	}
	if err := s.files.Remove(s.pendingPath()); err != nil {
		return failure.Wrap(failure.CodeStorage, "deploy: clear pending marker", err)
	}
	s.reconciled = false
	return nil
}

// Read only the canonical, locally issued marker. A corrupt or ambiguous
// record must not be mistaken for an empty slot by a later deployment.
func (s *stageSession) readPending(ctx context.Context) (pending, error) {
	body, err := s.files.Read(ctx, s.pendingPath(), 4096)
	if errors.Is(err, store.ErrNotFound) {
		return pending{}, nil
	}
	if err != nil {
		return pending{}, failure.Wrap(failure.CodeStorage, "deploy: pending marker", err)
	}
	var m pending
	if json.Unmarshal(body, &m) != nil || !m.valid() {
		return pending{}, failure.New(failure.CodeStorage, "deploy: invalid pending marker")
	}
	canonical, err := json.Marshal(m)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, body) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return pending{}, failure.New(failure.CodeStorage, "deploy: ambiguous pending marker")
	}
	return m, nil
}

func (m pending) valid() bool {
	run, err := hex.DecodeString(m.Run)
	if err != nil || len(run) != 16 || hex.EncodeToString(run) != m.Run || !evidence.Digest(m.Plan).Valid() {
		return false
	}
	return m.Observed.Valid() || (m.Observed == "" && m.Committed == nil)
}

func (s *stageSession) loadPending(ctx context.Context) error {
	m, err := s.readPending(ctx)
	if err != nil {
		return err
	}
	s.pending = m
	if s.retry.Plan != "" && (m.Run != s.retry.Run || m.Plan != s.retry.Plan || m.Observed != s.retry.Observed) {
		return s.unconfirmed("pending execution changed before lease acquisition")
	}
	if s.pending.Plan == s.plan && s.pending.Run != "" {
		s.receipt.PreviousRun = s.pending.Run
		if s.opt.VerifyOnly && s.pending.Run != s.opt.Origin {
			// An earlier release did not issue shared execution IDs. A new
			// apply may explicitly record the pending run that blocked it.
			var origin DeviceReceipt
			path := "runs/" + s.opt.Origin + "/devices/" + store.Name(s.d.Device.ID) + ".json"
			err := s.files.ReadJSON(ctx, path, 0, &origin)
			if err != nil || origin.PreviousRun != s.pending.Run {
				return s.stop("pending write belongs to a different execution")
			}
		}
	}
	return nil
}
