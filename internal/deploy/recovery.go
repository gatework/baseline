package deploy

import (
	"context"
	"errors"
	"slices"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
)

// RecoveryPlan is a review-only inverse bound to the last acknowledged
// configuration. An uncertain or subsequently altered stage has no inverse.
type RecoveryPlan struct {
	FromRun  string           `json:"from_run"`
	Before   evidence.Digest  `json:"expected_current"`
	Restore  evidence.Digest  `json:"expected_restored"`
	Commands []change.Command `json:"commands"`
}

// recovery consults the original native stage acknowledgements and a fresh
// read. The boundary has to cover every completed or attempted stage.
func (s *stageSession) recovery(ctx context.Context) error {
	origin := s.opt.Origin
	if s.pending.Plan == s.plan && s.pending.Run != "" {
		origin = s.pending.Run
	}
	if origin == "" {
		return nil
	}
	s.receipt.PreviousRun = origin
	var prev DeviceReceipt
	path := deviceReceiptPath(s.files.Root(), origin, s.d.Device.ID)
	err := s.files.ReadJSON(ctx, path, 0, &prev)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	s.receipt.PreviousStages = slices.Clone(prev.Stages)
	observed := prev.Observed
	if s.pending.Run == origin {
		// A started stage invalidates the previous boundary, including the
		// window after a write and before its new readback.
		observed = s.pending.Observed
	}
	if !observed.Valid() || observed != s.observed || len(prev.Stages) == 0 {
		return nil
	}
	// A partial execution can only be a prefix of the automatic schedule.
	// Repeated, reordered or manual stages cannot authorize an inverse.
	steps := reviewedStages(s.d, false)
	if len(prev.Stages) > len(steps) || prev.Stages[len(prev.Stages)-1].Observed != observed {
		return nil
	}
	recovery := RecoveryPlan{FromRun: origin, Before: observed, Restore: s.baseline()}
	for i, pr := range slices.Backward(prev.Stages) {
		if pr.Action != steps[i].action || pr.Stage != steps[i].stage || !pr.Observed.Valid() {
			return nil
		}
		st := s.d.Actions[pr.Action].Stages[pr.Stage]
		if !pr.ConfigVerified || len(st.Rollback) == 0 || (!pr.Ack.Committed && pr.Ack.Accepted != len(st.Commands)) {
			return nil
		}
		recovery.Commands = append(recovery.Commands, st.Rollback...)
	}
	// Read-only verification may succeed even if no independent ownership
	// proof is available for a later inverse.
	if s.opt.Probe != nil && s.opt.Probe(ctx, ProbeRequest{Run: s.run, Origin: origin, Plan: s.plan, Device: s.d.Device, Phase: "recover_owned", Before: s.baseline(), Observed: s.observed}) == nil && ctx.Err() == nil {
		s.receipt.Recovery = &recovery
	}
	return nil
}
