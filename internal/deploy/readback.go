package deploy

import (
	"cmp"
	"context"
	"errors"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline/remediate"
)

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
			} else if !s.opt.VerifyOnly {
				s.receipt.Problem = ""
			}
			identityMatched = err == nil
		}
		done, err := evaluate(action, nil)
		if err != nil && (!s.opt.VerifyOnly || action.Status == remediate.Ready) {
			s.receipt.Actions[k.action] = &ActionReceipt{Status: "failed", Business: "not_checked"}
			return false, s.stop("current policy or resource evidence could not be verified")
		}
		done = err == nil && done && identityMatched
		a := &ActionReceipt{Status: "pending", ConfigVerified: done, Business: "not_applicable"}
		if !done && (s.opt.VerifyOnly || s.checked) {
			a.Status = "failed"
		}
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
	s.receipt.Observed = digest
	if s.checked && s.observed != digest {
		return model{}, s.stop("configuration drifted after native stage readback")
	}
	s.observed = digest
	done, err := s.assess(ctx, config)
	if err != nil {
		return model{}, err
	}
	s.receipt.ConfigVerified = done
	if !s.checked {
		if err := s.precheck(ctx, config, done, digest); err != nil {
			return model{}, err
		}
	}

	if !done {
		return model{Digest: digest}, nil
	}
	if err := s.verifyBusiness(ctx); err != nil {
		return model{}, err
	}
	// An exact, independently confirmed unsaved state can make this a
	// save-only attempt. A read itself never issues a device write.
	if len(s.receipt.Stages) == 0 {
		s.allowSaveOnly = false
		if err := s.reconcilePersistence(ctx); err != nil {
			return model{}, err
		}
		return model{Digest: digest, Satisfied: !s.allowSaveOnly}, nil
	}
	return model{Digest: digest, Satisfied: done}, nil
}

func (s *stageSession) precheck(ctx context.Context, config string, done bool, digest evidence.Digest) error {
	s.before = digest
	if err := s.loadPending(ctx); err != nil {
		return err
	}
	s.checked = true
	if s.pending.Plan != "" && s.pending.Plan != s.plan {
		return s.unconfirmed("another plan has an unresolved write; verify that plan first")
	}
	if s.pending.Plan != "" {
		s.before = s.baseline()
	}
	if s.opt.VerifyOnly {
		if err := s.recovery(ctx); err != nil {
			return err
		}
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
		s.reconciled = true
		return s.stop("original state restored; reviewed target still outstanding")
	}
	if !done && s.opt.VerifyOnly {
		return s.verifyPartial(ctx)
	}
	if !done && s.pending.Plan != "" {
		return s.unconfirmed("previous write unresolved; reconcile live state before replanning")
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

// A manual action can still be outstanding after the automatic subset has
// succeeded. Reconcile only the exact automatic write before manual changes
// alter the observed digest. The whole plan remains incomplete.
func (s *stageSession) verifyPartial(ctx context.Context) error {
	probeErr := s.verifyBusiness(ctx)
	anyDone, autoDone := false, true
	for _, k := range s.steps {
		a := s.receipt.Actions[k.action]
		done := a.ConfigVerified && (a.Business == "not_applicable" || a.Business == "verified")
		anyDone = anyDone || done
		if s.d.Actions[k.action].Status == remediate.Ready && !done {
			autoDone = false
		}
	}
	if s.pending.Plan != "" && !autoDone {
		return s.unconfirmed("previous write unresolved; reconcile live state before replanning")
	}
	if anyDone {
		if err := s.reconcilePersistence(ctx); err != nil {
			return err
		}
	}
	return errors.Join(s.stop(cmp.Or(s.receipt.Problem, "live configuration does not satisfy reviewed actions")), probeErr)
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
			a.Status = "failed"
			a.Business = "failed"
			result = errors.Join(result, err)
			continue
		}
		a.Business = "verified"
	}
	s.receipt.BusinessVerified = s.receipt.BusinessRequired && result == nil && s.receipt.ConfigVerified
	return result
}
