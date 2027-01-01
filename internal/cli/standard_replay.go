package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/policy"
)

const standardPreviewVersion = 2

// Pre-versioned drafts bind the exact JSON spelling. Never fall back to
// accepting the old spelling when verifying a versioned receipt.
func (e *standardEdit) previewDigest(version int, source, revision evidence.Digest) (evidence.Digest, error) {
	intent := *e
	domain := "baseline/standard-preview/v1"
	switch version {
	case 0:
	case standardPreviewVersion:
		domain = "baseline/standard-preview/v2"
		if intent.Params != "" {
			params, err := policy.LiteralParameters(intent.Params)
			if err != nil {
				return "", err
			}
			// Sort object keys while preserving list order and explicit empty lists.
			raw, err := json.Marshal(params)
			if err != nil {
				return "", nboot.FieldError("params")
			}
			intent.Params = string(raw)
		}
	default:
		return "", usageError(textUnknownPreviewVersion)
	}
	body, err := json.Marshal(intent)
	if err != nil {
		return "", nboot.FieldError("params")
	}
	return evidence.NewHasher(domain).String("intent", string(body)).
		String("source", string(source)).String("impact", string(revision)).Sum(), nil
}

// Browsing draft history needs the environment but no snapshot or live inventory.
func (a *app) standardEnvironment(ctx context.Context) (string, error) {
	cfg, err := a.settings(ctx)
	if err != nil {
		return "", err
	}
	profile, err := a.runtimeEnv().ReadEnvironment(ctx, a.read.Environment, cfg.Environment)
	if err != nil {
		return "", err
	}
	if profile == nil || !a.localStandards() {
		return "", usageError(textLocalDraftEnv)
	}
	return profile.Name, nil
}

func (a *app) namedStandard(ctx context.Context, name string) (standardRecord, standardVersion, error) {
	var r standardRecord
	var v standardVersion
	env, err := a.standardEnvironment(ctx)
	if err != nil {
		return r, v, err
	}
	base, err := a.standardPath(env, name)
	if err != nil {
		return r, v, err
	}
	if err := a.readStandardRecord(ctx, base+".json", &r); err != nil {
		return r, v, err
	}
	if r.Name != name || r.Edit.Environment != env || !r.Formal.Valid() || !r.Preview.Valid() || !r.Candidate.Valid() {
		return r, v, usageError(textDraftBinding)
	}
	v, err = a.standardVersion(ctx, base, r)
	return r, v, err
}

// reviewedTrial is the same gate for reading a publishable draft and for
// installing it. A stale draft remains available explicitly with --saved.
func (a *app) reviewedTrial(ctx context.Context, r standardRecord) (standardTrial, error) {
	a.snapshotID = r.Edit.Snapshot
	trial, err := a.standardTrial(ctx, r.Edit, r.PreviewVersion, nil)
	if err != nil {
		return trial, fmt.Errorf("%w。"+textStandardRetry, err, r.Name, r.Name)
	}
	p := trial.preview
	var reason, message string
	switch {
	case r.EvaluatedOn != "" && r.EvaluatedOn != trial.evaluatedOn:
		reason, message = "evaluation_date_changed", textDraftNewDay
	case p.StandardDigest != r.Formal:
		reason, message = "standard_changed", textDraftPolicyChange
	case p.Impact.Partial:
		reason, message = "incomplete_evidence", textDraftInsufficient
	case p.PreviewDigest != r.Preview || p.CandidateDigest != r.Candidate:
		reason, message = "preview_changed", textDraftTrialChanged
	default:
		return trial, nil
	}
	return trial, ncli.WithIssue(usageError("%s。"+textStandardRetry, message, r.Name, r.Name), "name", reason)
}

func (a *app) recalculateStandard(cmd *cobra.Command, o standardOptions) error {
	if !a.localStandards() || !validReportName(o.from) || o.name == o.from {
		return usageError(textFromDraftName)
	}
	for _, flag := range []string{"snapshot", "check", "select", "exclude", "params", "recommendation", "min-samples", "quorum", "exact-endpoints", "review-plan", "waiver", "owner", "expires", "reason"} {
		if cmd.Flags().Changed(flag) {
			return ncli.WithIssue(usageError(textFromDraftConflict, flag), flag, "conflict")
		}
	}
	r, history, err := a.namedStandard(cmd.Context(), o.from)
	if err != nil {
		return err
	}
	if history.State != "draft" || r.PreviewVersion != 0 && r.PreviewVersion != standardPreviewVersion {
		return usageError(textFromDraftOnly)
	}
	o.standardEdit = r.Edit
	o.From, o.FromPreview = r.Name, r.Preview
	a.snapshotID = o.Snapshot
	return a.previewStandard(cmd, o, &r)
}

// Only the local --from route can display a saved summary. Keep historical
// values separate from the fresh impact and never use them as a new target.
type standardRecalculation struct {
	StandardPreview
	OriginalName    string        `json:"from"`
	Original        *standardSave `json:"local_original,omitempty"`
	PreviousDate    string        `json:"previous_date,omitempty"`
	EvaluatedOn     string        `json:"evaluated_on"`
	StandardChanged bool          `json:"standard_changed"`
}

func (r *standardRecord) recalculation(p StandardPreview, date string) standardRecalculation {
	return standardRecalculation{StandardPreview: p, OriginalName: r.Name, Original: r.Saved, PreviousDate: r.EvaluatedOn,
		EvaluatedOn: date, StandardChanged: r.Formal != p.StandardDigest}
}

func (p standardRecalculation) write(w io.Writer) {
	fmt.Fprintf(w, textStandardFrom+"\n", p.OriginalName)
	if p.PreviousDate != "" && p.PreviousDate != p.EvaluatedOn {
		fmt.Fprintf(w, textDraftEvaluationDates, term.SingleLine(p.PreviousDate), p.EvaluatedOn)
	}
	if p.StandardChanged {
		fmt.Fprintln(w, textDraftRecheckImpact)
	}
	if old := p.Original; old != nil {
		fmt.Fprintf(w, textStandardDifference, old.Affected, p.Impact.AffectedDevices, old.Relaxations,
			p.Impact.Relaxations, old.Exceptions, p.Impact.ExceptionChanges)
	}
}
