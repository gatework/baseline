package deploy

import (
	"context"
	"errors"
	"slices"

	"github.com/gatework/netops/change"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"
)

// RecoveryPlan is a review-only inverse bound to the last acknowledged
// configuration. An uncertain or subsequently altered stage has no inverse.
type RecoveryPlan struct {
	FromRun  string           `json:"from_run"`
	Before   evidence.Digest  `json:"expected_current"`
	Restore  evidence.Digest  `json:"expected_restored"`
	Commands []change.Command `json:"commands"`
}

func (s *stageSession) historyPath() string {
	return "observations/" + s.plan + "/" + store.Name(s.d.Device.ID) + ".json"
}

// recovery consults the original native stage acknowledgements and a fresh
// read. The boundary has to cover every completed or attempted stage.
func (s *stageSession) recovery(ctx context.Context) error {
	last := s.pending
	if last.Plan == "" {
		err := s.files.ReadJSON(ctx, s.historyPath(), 4096, &last)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	if last.Plan != s.plan || last.Run == "" {
		return nil
	}
	s.receipt.PreviousRun = last.Run
	var prev DeviceReceipt
	path := "runs/" + last.Run + "/devices/" + store.Name(s.d.Device.ID) + ".json"
	err := s.files.ReadJSON(ctx, path, 0, &prev)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	s.receipt.PreviousStages = slices.Clone(prev.Stages)
	if !last.Observed.Valid() || last.Observed != s.observed || len(prev.Stages) == 0 {
		return nil
	}
	recovery := RecoveryPlan{FromRun: last.Run, Before: last.Observed, Restore: s.baseline()}
	for _, pr := range slices.Backward(prev.Stages) {
		if pr.Action < 0 || pr.Action >= len(s.d.Actions) {
			return errors.New("deploy: invalid historic action")
		}
		stages := s.d.Actions[pr.Action].Stages
		if pr.Stage < 0 || pr.Stage >= len(stages) {
			return errors.New("deploy: invalid historic stage")
		}
		st := stages[pr.Stage]
		if len(st.Rollback) == 0 || (!pr.Ack.Committed && pr.Ack.Accepted != len(st.Commands)) {
			return nil
		}
		recovery.Commands = append(recovery.Commands, st.Rollback...)
	}
	// Read-only verification may succeed even if no independent ownership
	// proof is available for a later inverse.
	if s.opt.Probe != nil && s.opt.Probe(ctx, ProbeRequest{Plan: s.plan, Device: s.d.Device, Phase: "recover_owned", Before: s.baseline(), Observed: s.observed}) == nil {
		s.receipt.Recovery = &recovery
	}
	return nil
}
