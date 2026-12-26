package deploy

import (
	"context"
	"errors"
	"slices"
	"strconv"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"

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
	before, observed   evidence.Digest
	pending            pending
	secrets            map[string]string
	checked, committed bool
}

// Write receives the stage index emitted by operation.Render. It acknowledges
// one index only after native application and the business probe both succeed.
func (s *stageSession) Write(ctx context.Context, c change.Command) error {
	i, err := strconv.Atoi(c.Text)
	if err != nil || i < 0 || i >= len(s.steps) || i != len(s.receipt.Stages) || s.opt.VerifyOnly {
		return s.stop("invalid stage sequence")
	}
	k := s.steps[i]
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
	if _, err := s.files.WriteJSON(ctx, s.pendingPath(), s.pending); err != nil {
		return err
	}
	item := StageReceipt{Action: k.action, Stage: k.stage, Business: "pending"}
	if st.Verify == "config_only" {
		item.Business = "not_applicable"
	}
	s.receipt.Stages = append(s.receipt.Stages, item)
	r := &s.receipt.Stages[i]
	if len(lines) > 0 {
		ack, sendErr := s.native.Apply(ctx, lines)
		r.Ack = ack
		if sendErr != nil || (!ack.Committed && ack.Accepted != len(lines)) {
			return errors.Join(s.stop("native stage uncertain; inspect device and recorded acknowledgements"), s.record(ctx))
		}
		s.committed = ack.Committed
	}
	config, err = s.native.Config(ctx)
	if err != nil || config == "" {
		return errors.Join(s.stop("stage readback unavailable"), s.record(ctx))
	}
	s.observed, err = s.fingerprint(ctx, config)
	if err != nil {
		return errors.Join(err, s.record(ctx))
	}
	if err := s.stageEvidence(ctx, k, config, false); err != nil {
		return errors.Join(err, s.record(ctx))
	}
	s.receipt.Observed = s.observed
	r.ConfigVerified = true
	if err := s.record(ctx); err != nil {
		return err
	}
	s.pending.Observed = s.observed
	s.pending.Committed = new(s.committed)
	if _, err := s.files.WriteJSON(ctx, s.pendingPath(), s.pending); err != nil {
		return err
	}
	if err := s.probe(ctx, "verify", &k); err != nil {
		r.Business = "failed"
		return errors.Join(err, s.record(ctx))
	}
	if st.Verify != "config_only" {
		r.Business = "verified"
	}
	r.Verified = true
	return s.record(ctx)
}

func (s *stageSession) Save(ctx context.Context) error {
	if s.opt.VerifyOnly || !s.receipt.ConfigVerified || (s.receipt.BusinessRequired && !s.receipt.BusinessVerified) {
		return s.stop("persistence requested before verification")
	}
	config, err := s.native.Config(ctx)
	if err != nil || config == "" || !s.same(ctx, config) {
		return s.stop("running configuration changed before save")
	}
	if !s.committed {
		if err := s.probe(ctx, "save_owned", nil); err != nil {
			return err
		}
		if err := s.native.Save(ctx); err != nil {
			return s.stop("persistence unconfirmed")
		}
	}
	if err := s.probe(ctx, "persisted", nil); err != nil {
		return err
	}
	return s.finish(ctx)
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
func (s *stageSession) Collect(context.Context, []string) (capture.Capture, error) {
	return capture.Capture{}, errors.New("deploy: use configuration readback")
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
	_, err := s.files.WriteJSON(context.WithoutCancel(ctx), "runs/"+s.run+"/devices/"+store.Name(s.d.Device.ID)+".json", s.receipt)
	return err
}
func (s *stageSession) probe(ctx context.Context, phase string, k *stageKey) error {
	r := ProbeRequest{Plan: s.plan, Device: s.d.Device, Phase: phase, Before: s.before, Observed: s.observed}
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
		if st.Verify == "config_only" && (phase == "prepare" || phase == "verify") {
			return nil
		}
	}
	if s.opt.Probe == nil || s.opt.Probe(ctx, r) != nil {
		return s.stop("evidence unavailable: " + phase + " " + r.Verify)
	}
	return nil
}
func (s *stageSession) assess(ctx context.Context, config string) (bool, error) {
	evaluate, err := s.opt.Assess(ctx, s.d, config)
	if err != nil || evaluate == nil {
		return false, s.stop("current policy or resource evidence could not be verified")
	}
	ok := true
	prev := -1
	for _, k := range s.steps {
		if k.action == prev {
			continue
		}
		prev = k.action
		action := s.d.Actions[k.action]
		identityMatched := true
		if action.Stages[k.stage].Name == "add_monitoring_credential" {
			// The absent replacement is expected at precheck; current full
			// eligibility is checked by prepare before any write.
			line, err := s.communityLine(ctx, k, config, communityRetired)
			if err == nil {
				action.VerifiedCommunityLine = line
			}
			s.receipt.Problem = ""
			identityMatched = err == nil
		}
		done, err := evaluate(action, nil)
		if err != nil {
			return false, s.stop("current policy or resource evidence could not be verified")
		}
		done = done && identityMatched
		a := &ActionReceipt{ConfigVerified: done, Business: "not_applicable"}
		for _, st := range action.Stages {
			if st.Verify != "config_only" {
				a.Business = "pending"
				s.receipt.BusinessRequired = true
				break
			}
		}
		s.receipt.Actions[k.action] = a
		ok = ok && done
	}
	return ok, nil
}

func (s *stageSession) read(ctx context.Context) (model, error) {
	config, err := s.native.Config(ctx)
	if err != nil || config == "" {
		return model{}, s.stop("running configuration unavailable")
	}
	digest, err := s.fingerprint(ctx, config)
	if err != nil {
		return model{}, err
	}
	if s.checked && s.observed != digest {
		return model{}, s.stop("configuration drifted after native stage readback")
	}
	s.observed = digest
	done, err := s.assess(ctx, config)
	if err != nil {
		return model{}, err
	}
	if !s.checked {
		if err := s.precheck(ctx, config, done, digest); err != nil {
			return model{}, err
		}
	}

	s.receipt.ConfigVerified = done
	if !done {
		return model{Digest: digest}, nil
	}
	if err := s.verifyBusiness(ctx); err != nil {
		return model{}, err
	}
	// A pre-satisfied change is never saved blindly. With an unresolved
	// matching run, allow save-only recovery after an exact post-write read.
	if len(s.receipt.Stages) == 0 {
		if err := s.reconcilePersistence(ctx, digest); err != nil {
			return model{}, err
		}
	} else {
		s.pending.Observed = digest
		if _, err := s.files.WriteJSON(ctx, s.pendingPath(), s.pending); err != nil {
			return model{}, err
		}
	}
	return model{Digest: digest, Satisfied: done}, nil
}

func (s *stageSession) reconcilePersistence(ctx context.Context, digest evidence.Digest) error {
	if s.pending.Plan != "" && (!s.pending.Observed.Valid() || s.pending.Observed != digest) {
		return s.stop("pending write does not match current readback")
	}
	probeErr := s.probe(ctx, "persisted", nil)
	if probeErr == nil {
		return s.finish(ctx)
	}
	if s.opt.VerifyOnly || s.pending.Plan == "" {
		return probeErr
	}
	committed, known, err := s.priorCommit(ctx)
	if err != nil {
		return err
	}
	if committed || !known {
		return probeErr
	}
	if err := s.native.PreflightStages(ctx, nil); err != nil {
		return s.stop("native save preflight denied")
	}
	s.receipt.Problem = ""
	return s.Save(ctx)
}

// priorCommit recovers the last native acknowledgement for pending records
// issued before the commit mode was stored alongside the observed fingerprint.
func (s *stageSession) priorCommit(ctx context.Context) (committed, known bool, err error) {
	if s.pending.Committed != nil {
		return *s.pending.Committed, true, nil
	}
	var prev DeviceReceipt
	if err := s.files.ReadJSON(ctx, "runs/"+s.pending.Run+"/devices/"+store.Name(s.d.Device.ID)+".json", 0, &prev); err != nil {
		return false, false, err
	}
	for _, stage := range slices.Backward(prev.Stages) {
		if ack := stage.Ack; ack.Committed || ack.Accepted > 0 {
			return ack.Committed, true, nil
		}
	}
	return false, false, nil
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

func (s *stageSession) finish(ctx context.Context) error {
	if s.pending.Plan != "" && (s.pending.Plan != s.plan || !s.pending.Observed.Valid() || s.pending.Observed != s.observed) {
		return s.stop("pending write does not match current readback")
	}
	s.receipt.Persisted = true
	if err := s.record(ctx); err != nil {
		return err
	}
	if s.pending.Plan != "" {
		return s.files.Remove(s.pendingPath())
	}
	return nil
}

func (s *stageSession) precheck(ctx context.Context, config string, done bool, digest evidence.Digest) error {
	s.before = digest
	if err := s.loadPending(ctx); err != nil {
		return err
	}
	s.checked = true
	if s.opt.VerifyOnly {
		if err := s.recovery(ctx); err != nil {
			return err
		}
	}
	if s.pending.Plan != "" && s.pending.Plan != s.plan {
		return s.stop("another plan has an unresolved write; verify that plan first")
	}
	if !done && s.opt.VerifyOnly && s.pending.Plan == s.plan && digest == s.baseline() {
		// Reconciliation after a lost write acknowledgement or a manual restore.
		// Only the original plan can discharge its pending marker.
		if err := s.probe(ctx, "restored", nil); err != nil {
			return err
		}
		s.receipt.Restored = true
		if err := s.record(ctx); err != nil {
			return err
		}
		if err := s.files.Remove(s.pendingPath()); err != nil {
			return err
		}
		return s.stop("original state restored; reviewed target still outstanding")
	}
	if !done && s.pending.Plan != "" {
		return s.stop("previous write unresolved; reconcile live state before replanning")
	}
	if !done && s.opt.VerifyOnly {
		if err := s.verifyBusiness(ctx); err != nil {
			return err
		}
		return s.stop("live configuration does not satisfy reviewed actions")
	}
	if !done && digest != s.baseline() {
		return s.stop("configuration drifted since backup")
	}
	if !done {
		if err := s.prepare(ctx, config); err != nil {
			return err
		}
	}
	return nil
}

func (s *stageSession) loadPending(ctx context.Context) error {
	err := s.files.ReadJSON(ctx, s.pendingPath(), 4096, &s.pending)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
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

func (s *stageSession) baseline() evidence.Digest {
	if s.d.StateDigest != "" {
		return s.d.StateDigest
	}
	return s.d.SourceDigest
}
func (s *stageSession) fingerprint(ctx context.Context, config string) (evidence.Digest, error) {
	if s.d.StateDigest == "" {
		return evidence.DigestString(config), nil
	}
	if s.opt.Open.Fingerprint == nil {
		return "", s.stop("platform fingerprint unavailable")
	}
	sum, err := s.opt.Open.Fingerprint(ctx, s.d.Device, config)
	if err != nil || !sum.Valid() {
		return "", s.stop("platform fingerprint unavailable")
	}
	return sum, nil
}
func (s *stageSession) same(ctx context.Context, config string) bool {
	sum, err := s.fingerprint(ctx, config)
	return err == nil && sum == s.observed
}

func (s *stageSession) verifyBusiness(ctx context.Context) error {
	var result error
	for _, k := range s.steps {
		a := s.receipt.Actions[k.action]
		if !a.ConfigVerified || a.Business == "not_applicable" || a.Business == "failed" {
			continue
		}
		if err := s.probe(ctx, "verify", &k); err != nil {
			a.Business = "failed"
			result = errors.Join(result, err)
			continue
		}
		a.Business = "verified"
	}
	s.receipt.BusinessVerified = s.receipt.BusinessRequired && result == nil && s.receipt.ConfigVerified
	return result
}
