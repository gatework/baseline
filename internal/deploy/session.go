package deploy

import (
	"context"
	"errors"
	"strconv"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"

	"github.com/gatework/baseline/remediate"
)

// pending remains on disk from before the first send until a successful
// persistence probe. A process restart never blindly repeats a native block.
type pending struct {
	Run       string          `json:"run"`
	Plan      string          `json:"plan"`
	Committed *bool           `json:"committed,omitempty"`
	Observed  evidence.Digest `json:"observed,omitempty"`
}
type stageSession struct {
	native             Session
	opt                Options
	d                  remediate.DevicePlan
	steps              []stageKey
	plan, run          string
	files              *store.Store
	receipt            *DeviceReceipt
	saveReceipt        ops.SaveReceipt
	before, observed   evidence.Digest
	pending, retry     pending
	allowSaveOnly      bool
	reconciled         bool
	secrets            map[string]string
	checked, committed bool
}

// Write receives the stage index emitted by operation.Render. It acknowledges
// one index only after native application and the business probe both succeed.
func (s *stageSession) Write(ctx context.Context, c change.Command) error {
	if s.retry.Plan != "" {
		if c.Text != "save_only" || !s.allowSaveOnly || s.receipt.SaveAttempted || s.opt.VerifyOnly {
			return s.stop("invalid save-only request")
		}
		s.receipt.SaveOnly = true
		return s.saveRunning(ctx)
	}
	i, err := strconv.Atoi(c.Text)
	if err != nil || i < 0 || i >= len(s.steps) || i != len(s.receipt.Stages) || s.opt.VerifyOnly {
		return s.stop("invalid stage sequence")
	}
	k := s.steps[i]
	if err := s.writeStage(ctx, k); err != nil {
		s.receipt.Actions[k.action].Status = "failed"
		return errors.Join(err, s.record(ctx))
	}
	return nil
}

// Checkpoints are not requested for a stage adapter; native device operations
// and their acknowledgements stay within the block boundary.
func (s *stageSession) CanCheckpoint() bool { return false }
func (s *stageSession) Checkpoint(context.Context, string) error {
	return errors.New("deploy: checkpoint unsupported")
}
func (s *stageSession) Rollback(context.Context, string) error {
	return errors.New("deploy: restore requires reviewed recovery")
}
func (s *stageSession) Collect(context.Context, []string, *budget.Budget) (capture.Capture, error) {
	return capture.Capture{}, errors.New("deploy: use configuration readback")
}

func (s *stageSession) writeStage(ctx context.Context, k stageKey) error {
	st := s.d.Actions[k.action].Stages[k.stage]
	config, err := s.native.Config(ctx)
	if err != nil || config == "" || !s.same(ctx, config) {
		return s.stop("running configuration changed before stage")
	}
	lines, err := resolveCommands(ctx, s.resolve, st.Commands)
	if err != nil {
		return s.stop("secret reference unavailable or invalid")
	}
	if err := s.authorizeStage(ctx, k, config); err != nil {
		return err
	}
	s.pending = pending{Plan: s.plan, Run: s.run}
	if _, err := s.files.WriteJSONLimit(ctx, s.pendingPath(), s.pending, store.DefaultLimit); err != nil {
		return err
	}
	item := StageReceipt{Action: k.action, Stage: k.stage, Business: "pending"}
	if st.Verify == "config_only" {
		item.Business = "not_applicable"
	}
	s.receipt.Stages = append(s.receipt.Stages, item)
	r := &s.receipt.Stages[len(s.receipt.Stages)-1]
	if len(lines) > 0 {
		ack, sendErr := s.native.Apply(ctx, lines)
		r.Ack = ack
		if sendErr != nil || (!ack.Committed && ack.Accepted != len(lines)) {
			return s.stop("native stage uncertain; inspect device and recorded acknowledgements")
		}
		s.committed = ack.Committed
	}
	config, err = s.native.Config(ctx)
	if err != nil || config == "" {
		return s.stop("stage readback unavailable")
	}
	s.observed, err = s.fingerprint(ctx, config)
	if err != nil {
		return err
	}
	r.Observed, s.receipt.Observed = s.observed, s.observed
	if err := s.stageEvidence(ctx, k, config, false); err != nil {
		return err
	}
	r.ConfigVerified = true
	if err := s.record(ctx); err != nil {
		return err
	}
	s.pending.Observed = s.observed
	s.pending.Committed = new(s.committed)
	if _, err := s.files.WriteJSONLimit(ctx, s.pendingPath(), s.pending, store.DefaultLimit); err != nil {
		return err
	}
	if err := s.probe(ctx, "verify", &k); err != nil {
		r.Business = "failed"
		return err
	}
	if st.Verify != "config_only" {
		r.Business = "verified"
	}
	r.Verified = true
	return s.record(ctx)
}

func (s *stageSession) authorizeStage(ctx context.Context, k stageKey, config string) error {
	switch s.d.Actions[k.action].Stages[k.stage].Name {
	case "retire_monitoring_credential":
		if err := s.checkCommunity(ctx, k, config, communityPrepared); err != nil {
			return err
		}
	case "retire_targets":
		if err := s.stageEvidence(ctx, k, config, true); err != nil {
			return err
		}
		if err := s.probe(ctx, "verify", &k); err != nil {
			return err
		}
	}
	return s.probe(ctx, "stage_owned", &k)
}

// stageEvidence uses the actual device readback independently of transport and probe acknowledgements.
func (s *stageSession) stageEvidence(ctx context.Context, k stageKey, config string, prerequisite bool) error {
	action := s.d.Actions[k.action]
	st := action.Stages[k.stage]
	switch st.Name {
	case "add_monitoring_credential":
		return s.checkCommunity(ctx, k, config, communityPrepared)
	case "retire_monitoring_credential":
		line, err := s.communityLine(ctx, k, config, communityRetired)
		if err != nil {
			return err
		}
		action.VerifiedCommunityLine = line
	}
	evaluate, err := s.opt.Assess(ctx, s.d, config)
	if err != nil || evaluate == nil {
		return s.stop("stage readback evidence unavailable")
	}
	if prerequisite || k.stage+1 < len(action.Stages) {
		done, err := evaluate(action, &st)
		if err != nil || !done {
			return s.stop("stage readback does not confirm reviewed targets")
		}
		return nil
	}
	done, err := evaluate(action, nil)
	if err != nil || !done {
		return s.stop("stage readback does not confirm reviewed resource")
	}
	return nil
}

func (s *stageSession) pendingPath() string {
	return "pending/" + store.Name(s.d.Device.Mgmt.String()) + ".json"
}
func (s *stageSession) stop(reason string) error {
	s.receipt.Problem = reason
	return errors.New("deploy: " + reason)
}
func (s *stageSession) record(ctx context.Context) error {
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	ack, err := s.files.WriteJSONLimit(persist, "runs/"+s.run+"/devices/"+store.Name(s.d.Device.ID)+".json", s.receipt, store.DefaultLimit)
	if err != nil || !ack.Durable {
		return failure.Wrap(failure.CodeStorage, "deploy: device receipt not durable", err)
	}
	return nil
}
func (s *stageSession) probe(ctx context.Context, phase string, k *stageKey) error {
	r := ProbeRequest{Run: s.run, Origin: s.receipt.PreviousRun, Plan: s.plan, Device: s.d.Device, Phase: phase, Before: s.before, Observed: s.observed}
	if k != nil {
		a := s.d.Actions[k.action]
		st := a.Stages[k.stage]
		r.Action = k.action
		r.Stage = k.stage
		r.Subject = a.Subject
		r.Port = a.Port
		r.StageName = st.Name
		r.Verify = st.Verify
		r.Targets = st.Targets
		if st.Monitoring() {
			r.ConfigTargets = st.ReviewedEndpoints()
		}
		if st.Verify == "config_only" && (phase == "prepare" || phase == "verify") {
			return nil
		}
	}
	if s.opt.Probe != nil {
		err := s.opt.Probe(ctx, r)
		if err == nil && ctx.Err() == nil {
			return nil
		}
		if phase == "persisted" && ctx.Err() == nil && errors.Is(err, ErrNotPersisted) {
			s.receipt.Problem = "startup configuration does not match the verified running configuration"
			return ErrNotPersisted
		}
	}
	return s.stop("evidence unavailable: " + phase + " " + r.Verify)
}
func (s *stageSession) prepare(ctx context.Context, config string) error {
	s.secrets = make(map[string]string)
	if err := s.probe(ctx, "prepare_persistence", nil); err != nil {
		return err
	}
	batches := make([][]change.Command, 0, len(s.steps))
	for _, k := range s.steps {
		st := s.d.Actions[k.action].Stages[k.stage]
		if st.Monitoring() && len(st.ReviewedEndpoints()) == 0 {
			return s.stop("monitoring endpoint attributes missing; regenerate the reviewed plan")
		}
		lines, err := resolveCommands(ctx, s.resolve, st.Commands)
		if err != nil {
			return s.stop("secret reference unavailable or invalid")
		}
		if len(lines) != 0 {
			batches = append(batches, lines)
		}
		if st.Name == "add_monitoring_credential" {
			if err := s.checkCommunity(ctx, k, config, communityBefore); err != nil {
				return err
			}
		}
		if err := s.probe(ctx, "prepare", &k); err != nil {
			return err
		}
	}
	if err := s.native.PreflightStages(ctx, batches); err != nil {
		return s.stop("native batch preflight denied")
	}
	return ctx.Err()
}
