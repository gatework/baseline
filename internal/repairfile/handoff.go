package repairfile

import (
	"context"
	"errors"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"

	"github.com/gatework/baseline/remediate"
)

// Origin is the private issuance record. It does not grant permission to resume
// publication, run changes or sign on behalf of a remote planner.
type Origin struct {
	Digest             string          `json:"digest"`
	Environment        string          `json:"environment"`
	Channel            string          `json:"channel"`
	Issuer             evidence.Digest `json:"issuer,omitempty"`
	Request            string          `json:"request_id,omitempty"`
	Standard           evidence.Digest `json:"standard_sha256"`
	CredentialsUnbound bool            `json:"credentials_unbound"`
}

func originPath(digest string) string {
	return "plans/" + digest + "/origin.json"
}

func (p Publisher) recordOrigin(ctx context.Context, files *store.Store, plan remediate.Plan, unbound bool) error {
	// Only the original publisher can set provenance. A resumed export or
	// publication preserves the staged record.
	if !plan.StandardDigest.Valid() || p.Actor == "" && !p.Remote {
		return nil
	}
	record := Origin{Digest: plan.Digest, Environment: plan.Environment, Standard: plan.StandardDigest,
		CredentialsUnbound: unbound, Channel: "operator", Request: p.Request}
	if p.Actor != "" {
		record.Channel, record.Issuer = "local", evidence.DigestString(p.Actor)
	} else if p.Operator != "" {
		record.Issuer = evidence.DigestString(p.Operator)
	}
	// A second identical request cannot erase the original issuer. A new
	// formal revision or a newly bound source is a distinct review.
	var old Origin
	err := files.ReadJSON(ctx, originPath(plan.Digest), 4096, &old)
	if err == nil {
		if old.Digest != record.Digest || old.Environment != record.Environment || old.Standard != record.Standard {
			return errors.New("repairfile: conflicting origin")
		}
		if old.CredentialsUnbound == record.CredentialsUnbound {
			return nil
		}
		if !old.CredentialsUnbound || old.Issuer != record.Issuer || old.Channel != record.Channel {
			return errors.New("repairfile: changed credential binding")
		}
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	_, err = files.WriteJSONLimit(ctx, originPath(plan.Digest), record, 4096)
	return err
}

// IssuedOrigin reads the original publisher identity separately from the
// operator who may accept the plan. Older plans can still be shown.
func IssuedOrigin(ctx context.Context, root, digest, env string) (Origin, error) {
	var origin Origin
	if !evidence.Digest(digest).Valid() || env == "" {
		return origin, errors.New("repairfile: invalid review request")
	}
	if err := Issued(ctx, root, digest); err != nil {
		return origin, err
	}
	files, err := store.OpenExisting(root)
	if err != nil {
		return origin, err
	}
	if err = files.ReadJSON(ctx, originPath(digest), 4096, &origin); err != nil {
		return origin, err
	}
	if origin.Environment != env || origin.Digest != digest || !origin.Standard.Valid() ||
		(origin.Channel != "operator" && origin.Channel != "local") ||
		(origin.Channel == "local" && !origin.Issuer.Valid()) {
		return Origin{}, errors.New("repairfile: invalid origin binding")
	}
	return origin, nil
}

// ForRegistration accepts only an issued private plan. The operator channel
// creates no local staging record, so a local reviewer cannot resume it.
func (p Publisher) ForRegistration(ctx context.Context, digest, env string) (remediate.Plan, Origin, error) {
	var plan remediate.Plan
	origin, err := IssuedOrigin(ctx, p.State, digest, env)
	if err != nil {
		return plan, origin, err
	}
	if p.Actor == "" {
		return plan, origin, errors.New("repairfile: local reviewer required")
	}
	if origin.Channel == "local" {
		var unbound bool
		plan, unbound, err = p.Staged(ctx, digest, env)
		if err == nil && (origin.Issuer != evidence.DigestString(p.Actor) || origin.CredentialsUnbound != unbound) {
			return plan, origin, errors.New("repairfile: local publisher differs from original review")
		}
	} else {
		plan, err = storedPlan(ctx, p.State, digest)
	}
	if err == nil && (plan.Schema != remediate.PlanSchema || plan.Environment != env || plan.StandardDigest != origin.Standard) {
		return plan, origin, errors.New("repairfile: outdated or mismatched manual review")
	}
	return plan, origin, err
}
