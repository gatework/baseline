package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/remediate"
)

// A field-designed change has no deployable plan or executable stages. Keep
// both immutable receipts outside the deployment journal; neither can ever
// be used as a verification source for a device write.
type fieldRegistration struct {
	ID          string          `json:"registration_id"`
	Environment string          `json:"environment"`
	Report      string          `json:"report_name"`
	Digest      evidence.Digest `json:"report_sha256"`
	Standard    evidence.Digest `json:"standard_sha256"`
	Findings    []string        `json:"finding_ids"`
	Rule        string          `json:"rule"`
	Device      device.Device   `json:"device"`
	Ticket      string          `json:"ticket"`
	Actor       string          `json:"actor"`
	At          time.Time       `json:"registered_at"`
}

type fieldAcceptance struct {
	Registration  evidence.Digest       `json:"registration_sha256"`
	Actor         string                `json:"actor"`
	At            time.Time             `json:"accepted_at"`
	Evidence      string                `json:"evidence_ref"`
	Configuration remediate.EvidenceRef `json:"configuration"`
	Proof         string                `json:"configuration_ref"`
}

type fieldRecord struct {
	fieldRegistration
	Acceptance *fieldAcceptance `json:"acceptance,omitempty"`
	Reason     string           `json:"reason_code"`
}

func (r fieldRegistration) key() string {
	h := evidence.NewHasher("baseline/external/v1").String("environment", r.Environment).String("report", string(r.Digest)).String("ticket", r.Ticket)
	for _, id := range r.Findings {
		h.String("finding", id)
	}
	return string(h.Sum())[:32]
}

type fieldReceipt[T any] struct {
	Data T               `json:"data"`
	Sum  evidence.Digest `json:"sha256"`
}

func fieldDigest[T any](d T) (evidence.Digest, error) {
	body, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	return evidence.DigestOf(body), nil
}

// Callers hold the registration lock and have ruled out an existing file.
func publishField[T any](ctx context.Context, s *store.Store, name string, d T) error {
	sum, err := fieldDigest(d)
	if err != nil {
		return err
	}
	_, err = s.WriteJSONLimit(ctx, name, fieldReceipt[T]{Data: d, Sum: sum}, 1<<20)
	return err
}

var errFieldReceipt = errors.New(textFieldReceiptInvalid)

func loadField[T any](ctx context.Context, s *store.Store, name string, out *T) (evidence.Digest, error) {
	var entry fieldReceipt[T]
	if err := s.ReadJSON(ctx, name, 1<<20, &entry); err != nil {
		return "", err
	}
	sum, err := fieldDigest(entry.Data)
	if err != nil || sum != entry.Sum {
		return "", errFieldReceipt
	}
	*out = entry.Data
	return sum, nil
}

func (a *app) readField(ctx context.Context, s *store.Store, env, id string) (fieldRecord, error) {
	var r fieldRecord
	if !attemptID(id) {
		return r, errFieldReceipt
	}
	sum, err := loadField(ctx, s, "external/registrations/"+id+".json", &r.fieldRegistration)
	if err != nil {
		return r, err
	}
	if r.ID != id || r.key() != id || r.Environment != env || r.At.IsZero() || !r.Standard.Valid() || !r.Digest.Valid() || len(r.Findings) == 0 || !validReportName(r.Report) || r.Actor == "" || !fieldReference.MatchString(r.Ticket) || r.Rule == "" || !slices.IsSorted(r.Findings) {
		return fieldRecord{}, errFieldReceipt
	}
	for i, id := range r.Findings {
		if !evidence.Digest(id).Valid() || i > 0 && r.Findings[i-1] == id {
			return fieldRecord{}, errFieldReceipt
		}
	}
	r.Reason = "manual_pending"
	var accepted storedFieldAcceptance
	_, err = loadField(ctx, s, "external/acceptances/"+id+".json", &accepted)
	if errors.Is(err, store.ErrNotFound) {
		return r, nil
	}
	if err == nil && accepted.Registration == sum && accepted.Original == nil {
		accepted.Original = a.originalFieldSource(ctx, r.fieldRegistration)
	}
	if err != nil || accepted.Registration != sum || !accepted.At.After(r.At) || accepted.Actor == "" || !evidence.Digest(accepted.Proof).Valid() || !r.independent(accepted.Evidence, accepted) || !accepted.Configuration.ObservedAt.After(r.At) || accepted.Configuration.ObservedAt.After(accepted.At) {
		r.Reason = "receipt_unverified"
		return r, errFieldReceipt
	}
	r.Acceptance = &accepted.fieldAcceptance
	r.Reason = "manual_accepted"
	return r, nil
}

func (a *app) walkExternal(ctx context.Context, f progressFilter, visit progressVisitor) bool {
	if f.plan != "" {
		return false
	}
	root := a.remediationStateFor(f.env)
	if root == "" {
		return false
	}
	files, err := store.OpenExisting(root)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	accepted, listErr := files.List("external/acceptances")
	names, err := files.List("external/registrations")
	if err != nil {
		return true
	}
	partial := listErr != nil || slices.ContainsFunc(accepted, func(n string) bool {
		_, present := slices.BinarySearch(names, n)
		return !present
	})
	for _, name := range names {
		if ctx.Err() != nil {
			return true
		}
		id, ok := strings.CutSuffix(name, ".json")
		if !ok || !attemptID(id) {
			partial = true
			continue
		}
		if f.registration != "" && id != f.registration {
			continue
		}
		r, err := a.readField(ctx, files, f.env, id)
		if err != nil {
			partial = true
			if r.ID == "" {
				continue
			}
		}
		if !f.matchesRegistration(r) {
			continue
		}
		d, selected := f.selected[r.Device.ID]
		if f.selected != nil && !selected {
			continue
		}
		p := f.fieldProgress(r, err != nil, !selected || matchesReviewedDevice(d, r.Device))
		partial = partial || p.Reason == "receipt_unverified"
		if !selected {
			d = r.Device
		}
		visit(d, p)
	}
	return partial
}

func (f progressFilter) matchesRegistration(r fieldRecord) bool {
	if f.ticket != "" && r.Ticket != f.ticket {
		return false
	}
	return f.report == "" || r.Digest == f.report && slices.Contains(r.Findings, f.finding)
}

func (f progressFilter) fieldProgress(r fieldRecord, corrupt, matches bool) manualProgress {
	p := manualProgress{Registration: r.ID, ticket: r.Ticket, singleFinding: len(r.Findings) == 1, RegisteredAt: r.At, Manual: true, Business: "not_verified", Runtime: "not_applicable", Reason: r.Reason, Next: "accept_manual"}
	switch {
	case corrupt || r.At.After(f.at) || r.Acceptance != nil && r.Acceptance.At.After(f.at):
		p.block("receipt_unverified", "review_plan")
	case !matches || !f.current(r.Device):
		p.block("inventory_changed", "review_plan")
	case r.Standard != f.standard:
		p.block("policy_changed", "review_plan")
	case r.Acceptance != nil:
		p.Config = true
		p.VerifiedAt = r.Acceptance.At
		p.Next = "none"
	}
	return p
}

func (a *app) showExternal(cmd *cobra.Command, id string) (bool, error) {
	s, err := store.OpenExisting(a.remediationState())
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, runError(err)
	}
	r, err := a.readField(cmd.Context(), s, a.stateEnvironment, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		// A damaged acceptance must not hide a verified registration from
		// its local operator. Do not expose any unverified acceptance data.
		if r.Reason == "receipt_unverified" && r.ID == id {
			if writeErr := a.renderField(cmd, r); writeErr != nil {
				return true, writeErr
			}
			return true, errIncomplete
		}
		return true, runError(err)
	}
	return true, a.currentField(cmd, r)
}

func (a *app) currentField(cmd *cobra.Command, r fieldRecord) error {
	// Keep the original receipt visible for audit, even when today's
	// inventory or standard no longer qualifies it for the current queue.
	ctx := cmd.Context()
	f := progressFilter{env: r.Environment, at: a.env.Now()}
	if !a.bindProgress(ctx, &f) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r.Reason = "scope_unverified"
	} else {
		r.Reason = f.fieldProgress(r, false, true).Reason
	}
	if err := a.renderField(cmd, r); err != nil {
		return err
	}
	if r.ResultStatus() == "partial" {
		return errIncomplete
	}
	return nil
}

func (r fieldRecord) ResultStatus() string {
	if r.Reason == "receipt_unverified" || r.Reason == "scope_unverified" {
		return "partial"
	}
	return "ok"
}

func (a *app) renderField(cmd *cobra.Command, r fieldRecord) error {
	if a.json {
		return writeResult(cmd, r)
	}
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, textFieldRegistration, r.ID, term.SingleLine(r.Ticket), term.SingleLine(r.Device.Name), term.SingleLine(r.Rule), ticketLabel(r.Reason))
	if r.Reason == "receipt_unverified" {
		fmt.Fprintln(w, textFieldRestore)
	} else if v := r.Acceptance; v != nil {
		fmt.Fprintf(w, textFieldAcceptance, term.SingleLine(v.Evidence), term.SingleLine(v.Actor), v.At.Format(time.RFC3339))
	} else if r.Reason == "manual_pending" {
		for _, id := range r.Findings {
			fmt.Fprintf(w, textFieldConfigReview, issueCommand("recheck", id, "--from", r.Report, "--snapshot", "NEW", "--environment", r.Environment))
		}
		renderFieldAcceptance(w, r.ID, r.Ticket, "--snapshot", "NEW", r.Environment)
	}
	return nil
}
