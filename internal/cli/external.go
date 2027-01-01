package cli

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
)

// Permit opaque work-order references only. Evidence stays in the original
// system; the CLI never reads an attachment or follows a URL supplied here.
var fieldReference = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)

type fieldOptions struct {
	ticket, from, ref, batch string
}

func (a *app) fieldCommand(accept bool) *cobra.Command {
	var o fieldOptions
	cmd := &cobra.Command{Use: "track ID [ID ...]", Short: shortFieldTrack, Args: cobra.MinimumNArgs(1)}
	f := cmd.Flags()
	f.StringVar(&o.ticket, "ticket", "", flagFieldTicket)
	if accept {
		cmd.Use = "accept REGISTRATION_ID"
		cmd.Short = shortFieldAccept
		cmd.Args = cobra.ExactArgs(1)
		f.StringVar(&o.ref, "evidence", "", flagFieldEvidence)
		f.StringVar(&o.batch, "collection-id", "", flagFieldCollection)
	} else {
		f.StringVar(&o.from, "from", "", flagFieldReport)
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if !a.localStandards() || operator.ManagedActor(cmd.Context()) != "" || a.read.Live || a.policy != "" || a.noSettings || a.config != "" || a.envFile != "" || len(a.read.Select)+len(a.read.Exclude) > 0 {
			return usageError(textFieldLocalOnly)
		}
		if !fieldReference.MatchString(o.ticket) || o.ticket == "TICKET_ID" {
			return usageError(textFieldTicketRequired)
		}
		a.read.Offline = true
		if accept {
			return a.acceptField(cmd, args[0], o)
		}
		return a.trackField(cmd, args, o)
	}
	return cmd
}

func (a *app) trackField(cmd *cobra.Command, ids []string, o fieldOptions) error {
	ctx := cmd.Context()
	opts := repairPlanOptions{from: o.from}
	if len(ids) == 1 {
		opts.preview = strings.ToLower(ids[0])
	} else {
		opts.findings = ids
	}
	if err := opts.validateFindings(cmd); err != nil {
		return err
	}
	req, err := a.repairRequest(ctx, opts)
	if err != nil {
		return err
	}
	rep := req.Archive.Report
	if req.Archive.Partial || len(rep.Devices) != 1 || !rep.StandardDigest.Valid() {
		return usageError(textFieldCompleteReport)
	}
	if len(ids) == 1 {
		ids = []string{req.Finding}
	}
	slices.Sort(ids)
	req.Finding = ids[0]
	preview, err := PreviewRepair(ctx, req)
	if err != nil {
		return runError(err)
	}
	if preview.State != "manual_design" || !slices.Equal(ids, preview.Required) {
		return usageError(textFieldCompleteGroup)
	}
	actor, err := a.standardActor(ctx)
	if err != nil {
		return err
	}
	d := rep.Devices[0]
	current, ok := req.History.Members.ByAddr(d.Device.Mgmt)
	if !ok || !matchesReviewedDevice(req.Config.Classify(current), d.Device) {
		return usageError(textFieldCheckIdentity)
	}
	reg := fieldRegistration{Environment: rep.Environment, Report: o.from, Digest: req.Archive.Digest, Standard: rep.StandardDigest, Findings: ids, Rule: preview.Rule, Device: d.Device, Ticket: o.ticket, Actor: actor, At: req.At.UTC()}
	reg.ID = reg.key()
	return a.registerField(cmd, reg, d.Source.BatchID)
}

func (a *app) registerField(cmd *cobra.Command, reg fieldRegistration, batch string) error {
	ctx := cmd.Context()
	root := a.remediationStateFor(reg.Environment)
	if root == "" {
		return usageError(textFieldEnvironment)
	}
	files, err := store.Open(root)
	if err != nil {
		return runError(err)
	}
	lock, err := files.Lock(ctx, "external/"+reg.ID, 5*time.Second)
	if err != nil {
		return runError(err)
	}
	defer lock.Close()
	old, err := a.readField(ctx, files, reg.Environment, reg.ID)
	if err == nil {
		return a.currentField(cmd, old)
	}
	if !errors.Is(err, store.ErrNotFound) {
		return runError(err)
	}
	// Do not create a new registration under a surviving old acceptance.
	var orphan storedFieldAcceptance
	if _, err := loadField(ctx, files, "external/acceptances/"+reg.ID+".json", &orphan); !errors.Is(err, store.ErrNotFound) {
		return runError(errFieldReceipt)
	}
	if batch != "" {
		if err := a.protect(ctx, reg.Environment, "baseline-external", reg.ID, []string{batch}); err != nil {
			return runError(err)
		}
	}
	if err := publishField(ctx, files, "external/registrations/"+reg.ID+".json", reg); err != nil {
		return runError(err)
	}
	return a.renderField(cmd, fieldRecord{fieldRegistration: reg, Reason: "manual_pending"})
}

func (o fieldOptions) validateAcceptance(id, snapshot string) error {
	if !attemptID(id) || !fieldReference.MatchString(o.ref) || o.ref == "EVIDENCE_REF" {
		return usageError(textFieldEvidenceRequired)
	}
	if o.ref == o.ticket || o.ref == o.batch || o.ref == snapshot {
		return usageError(textFieldSeparateEvidence)
	}
	if (o.batch == "") == (snapshot == "") || o.batch != "" && !runtimePin.MatchString(o.batch) || snapshot != "" && !evidence.Digest(snapshot).Valid() {
		return usageError(textFieldProofSource)
	}
	return nil
}

func (a *app) acceptField(cmd *cobra.Command, id string, o fieldOptions) error {
	ctx := cmd.Context()
	if err := o.validateAcceptance(id, a.snapshotID); err != nil {
		return err
	}
	_, env, inv, err := a.snapshotInventory(ctx)
	if err != nil {
		return runError(err)
	}
	if inv == nil || env == "" {
		return usageError(textFieldOriginalEnv)
	}
	files, err := store.OpenExisting(a.remediationStateFor(env))
	if err != nil {
		return runError(err)
	}
	lock, err := files.Lock(ctx, "external/"+id, 5*time.Second)
	if err != nil {
		return runError(err)
	}
	defer lock.Close()
	r, err := a.readField(ctx, files, env, id)
	if err != nil {
		return runError(err)
	}
	if r.Ticket != o.ticket {
		return usageError(textFieldOriginalTicket)
	}
	if old := r.Acceptance; old != nil {
		if old.Evidence != o.ref || o.batch != "" && old.Configuration.CollectionID != o.batch || a.snapshotID != "" && string(old.Configuration.Snapshot) != a.snapshotID {
			return usageError(textFieldNoReplacement)
		}
		return a.currentField(cmd, r)
	}
	cfg, err := a.inspectionSettings(ctx)
	if err != nil {
		return runError(err)
	}
	pol, err := cfg.CompiledPolicy(ctx)
	if err != nil {
		return runError(err)
	}
	current, ok := inv.ByAddr(r.Device.Mgmt)
	if !ok || !matchesReviewedDevice(cfg.Classify(current), r.Device) || r.Standard != pol.Digest() {
		return usageError(textFieldScopeChanged)
	}
	receipt, err := a.fieldProof(ctx, r.fieldRegistration, o)
	if err != nil {
		return err
	}
	if o.batch != "" {
		if err := a.protect(ctx, env, "baseline-external-acceptance", r.ID, []string{o.batch}); err != nil {
			return runError(err)
		}
	}
	if err := publishField(ctx, files, "external/acceptances/"+r.ID+".json", receipt); err != nil {
		return runError(err)
	}
	r.Acceptance = &receipt.fieldAcceptance
	r.Reason = "manual_accepted"
	return a.renderField(cmd, r)
}

// Re-evaluate all original objects against the same pinned source at one
// instant. A free-form attestation cannot substitute for a configuration pass.
func (a *app) fieldProof(ctx context.Context, r fieldRegistration, o fieldOptions) (storedFieldAcceptance, error) {
	var receipt storedFieldAcceptance
	at := a.env.Now()
	for _, id := range r.Findings {
		query := issueOptions{id: id, from: r.Report, batch: o.batch}
		scan, err := a.issueArchive(ctx, query, device.Selector{})
		if err != nil {
			return receipt, err
		}
		q := newIssueQuery("recheck", query, at, nil)
		result, err := q.run(ctx, scan)
		if err != nil {
			return receipt, err
		}
		if result.Digest != r.Digest || !result.Formal || q.selected == nil || !matchesReviewedDevice(q.selected.Device, r.Device) {
			return receipt, usageError(textFieldOriginalChanged)
		}
		if err := a.verifyIssue(ctx, query, q, result); err != nil {
			return receipt, err
		}
		v := result.Verification
		if v == nil || v.State != "config_resolved" || v.NewRef == "" || !v.After.ObservedAt.After(r.At) || v.After.ObservedAt.After(at) || receipt.Proof != "" && receipt.Proof != v.NewRef {
			return receipt, usageError(textFieldRecheckRequired)
		}
		receipt.Original = fieldSource(q.selected)
		receipt.Proof = v.NewRef
		receipt.Configuration = v.After
	}
	if !r.independent(o.ref, receipt) {
		return receipt, usageError(textFieldIndependentRecord)
	}
	digest, err := fieldDigest(r)
	if err != nil {
		return receipt, runError(err)
	}
	actor, err := a.standardActor(ctx)
	if err != nil {
		return receipt, err
	}
	receipt.Registration, receipt.Actor, receipt.At, receipt.Evidence = digest, actor, at.UTC(), o.ref
	return receipt, nil
}
