package repairfile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/baseline/remediate"
)

// Publication records the first unfinished step. Issued refers to the private
// receipt. Exporting an optional directory does not authorize execution.
type Publication struct {
	Stage     string `json:"stage"`
	Completed bool   `json:"completed"`
	Issued    bool   `json:"issued"`
	Exported  bool   `json:"exported"`
	Resumable bool   `json:"resumable"`
}

// Publisher serializes issuance by digest. Protect and Index must be idempotent
// for that digest. Neither an exported directory nor a caller-supplied plan is
// sufficient to resume issuance.
type Publisher struct {
	State, Actor      string
	Operator, Request string
	Remote            bool
	Protect           func(context.Context, remediate.Plan) error
	Index             func(context.Context, remediate.Plan) error
}

type stagingRecord struct {
	Digest             string          `json:"digest"`
	Environment        string          `json:"environment"`
	Actor              evidence.Digest `json:"actor"`
	CredentialsUnbound bool            `json:"credentials_unbound"`
}

// Staged validates the private manifest and the identity which initiated it.
// A missing record, historical schema or different environment requires a new plan.
func (p Publisher) Staged(ctx context.Context, digest, environment string) (remediate.Plan, bool, error) {
	plan, unbound, err := p.actorPlan(ctx, digest, environment)
	if err == nil && plan.Schema != remediate.PlanSchema {
		return remediate.Plan{}, false, errors.New("repairfile: publication scope mismatch")
	}
	return plan, unbound, err
}

// ReviewIssued permits historical review only. Require both the private
// issuance receipt and the matching local actor and environment record.
func (p Publisher) ReviewIssued(ctx context.Context, digest, environment string) (remediate.Plan, error) {
	if !evidence.Digest(digest).Valid() || environment == "" {
		return remediate.Plan{}, errors.New("repairfile: invalid review identity")
	}
	if err := Issued(ctx, p.State, digest); err != nil {
		return remediate.Plan{}, err
	}
	plan, _, err := p.actorPlan(ctx, digest, environment)
	return plan, err
}

// Publish stages the private plan first. Each subsequent step can be retried
// from that immutable input, including a directory rename with uncertain sync.
// Holds protect the staged dependency even when indexing is interrupted.
func (p Publisher) Publish(ctx context.Context, plan remediate.Plan, dir string, unbound bool) (result Publication, err error) {
	result.Stage = "private"
	if err := plan.Validate(); err != nil {
		return result, err
	}
	trusted, err := store.Open(p.State)
	if err != nil {
		return result, err
	}
	lock, err := trusted.Lock(ctx, issued(plan.Digest), 5*time.Second)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	if _, err := trusted.WriteJSONLimit(ctx, "plans/"+plan.Digest+"/plan.json", plan, maxPlan); err != nil {
		return result, err
	}
	if p.Actor != "" {
		record := stagingRecord{Digest: plan.Digest, Environment: plan.Environment, Actor: evidence.DigestString(p.Actor), CredentialsUnbound: unbound}
		if _, err := trusted.WriteJSONLimit(ctx, p.recordPath(plan.Digest), record, 4096); err != nil {
			return result, err
		}
		result.Resumable = true
	}
	if err := p.recordOrigin(ctx, trusted, plan, unbound); err != nil {
		return result, err
	}
	if p.Protect != nil {
		result.Stage = "protect"
		if err := p.Protect(ctx, plan); err != nil {
			return result, err
		}
	}
	if p.Index != nil {
		result.Stage = "index"
		if err := p.Index(ctx, plan); err != nil {
			return result, err
		}
	}
	result.Stage = "issue"
	if _, err := trusted.Write(ctx, issued(plan.Digest), []byte(plan.Digest)); err != nil {
		return result, err
	}
	result.Issued = true
	if dir != "" {
		result.Stage = "export"
		if err := exportPlan(ctx, dir, plan); err != nil {
			return result, err
		}
		result.Exported = true
	}
	result.Stage, result.Completed, result.Resumable = "complete", true, false
	return result, nil
}

func (p Publisher) actorPlan(ctx context.Context, digest, environment string) (remediate.Plan, bool, error) {
	var empty remediate.Plan
	if p.Actor == "" || !evidence.Digest(digest).Valid() {
		return empty, false, errors.New("repairfile: invalid publication identity")
	}
	s, err := store.OpenExisting(p.State)
	if err != nil {
		return empty, false, err
	}
	var rec stagingRecord
	if err := s.ReadJSON(ctx, p.recordPath(digest), 4096, &rec); err != nil {
		return empty, false, err
	}
	if rec.Actor != evidence.DigestString(p.Actor) || rec.Environment != environment || rec.Digest != digest {
		return empty, false, errors.New("repairfile: publication identity mismatch")
	}
	plan, err := storedPlan(ctx, p.State, digest)
	if err != nil {
		return empty, false, err
	}
	if plan.Environment != environment {
		return empty, false, errors.New("repairfile: publication scope mismatch")
	}
	return plan, rec.CredentialsUnbound, nil
}

func (p Publisher) recordPath(digest string) string {
	return "plans/" + digest + "/publication-" + string(evidence.DigestString(p.Actor)) + ".json"
}

func exportPlan(ctx context.Context, dir string, plan remediate.Plan) error {
	if _, err := os.Lstat(dir); err == nil {
		saved, err := Load(ctx, dir)
		if err != nil {
			return fmt.Errorf("repairfile: existing plan directory: %w", err)
		}
		if saved.Digest != plan.Digest {
			return errors.New("repairfile: destination contains a different plan")
		}
		return disk.SyncDir(filepath.Dir(filepath.Clean(dir)))
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return publish(dir, func(tmp *store.Store) error {
		_, err := tmp.WriteJSONLimit(ctx, "plan.json", plan, maxPlan)
		return err
	})
}
