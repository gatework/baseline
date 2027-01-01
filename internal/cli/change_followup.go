package cli

import (
	"fmt"
	"io"
	"slices"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/internal/repairfile"
	"github.com/gatework/baseline/remediate"
)

type registrationStatus struct {
	deploy.Report
	Progress []manualProgress `json:"progress"`
	Partial  bool             `json:"tracking_partial"`
}

func (r registrationStatus) ResultStatus() string {
	if r.Partial {
		return "partial"
	}
	return "ok"
}

func showChangeCommand(environment, ref string) string {
	return cliPrefix() + " " + term.ShellCommand([]string{"change", "--show", ref, "--environment", environment})
}

// The immutable receipt remains registered. Only the separate projection
// describes subsequent verification and the steps that still need attention.
func (a *app) showRegistration(cmd *cobra.Command, r deploy.Report) error {
	out := registrationStatus{Report: r, Progress: []manualProgress{}}
	f := progressFilter{env: a.stateEnvironment, plan: r.Plan, registration: r.Run, at: a.env.Now()}
	out.Partial = a.walkProgress(cmd.Context(), f, func(d device.Device, p manualProgress) {
		p.Device = d.ID
		out.Progress = append(out.Progress, p)
	})
	out.Partial = out.Partial || len(out.Progress) == 0
	if a.json {
		if err := writeChangeResult(cmd, "show", out); err != nil {
			return err
		}
	} else {
		a.renderRegistration(cmd.OutOrStdout(), out)
	}
	if out.Partial {
		return errIncomplete
	}
	return nil
}

func (a *app) renderRegistration(w io.Writer, out registrationStatus) {
	r := out.Report
	fmt.Fprintf(w, "登记 %s  计划 %s  工单 %s  接收人 %s\n", r.Run, r.Plan, term.SingleLine(r.Ticket), term.SingleLine(r.Actor))
	if r.Source != nil {
		fmt.Fprintf(w, "签发来源 %s  请求 %s\n", term.SingleLine(r.Source.Channel), term.SingleLine(r.Source.Request))
	}
	fmt.Fprintln(w, "登记时未连接设备。以下为独立复验记录。")
	if out.Partial {
		fmt.Fprintln(w, "验收历史不完整，请核对原记录。")
	}
	for _, p := range out.Progress {
		fmt.Fprintf(w, textChangeEvidence, term.SingleLine(p.Device), progressLabels[p.Reason],
			verificationLabel(p.Config), observationLabel(p.Runtime), observationLabel(p.Business), verificationLabel(p.Persisted))
		if !out.Partial && p.Next == "verify_runtime" {
			fmt.Fprintf(w, textClockReview, clockCommand(a.stateEnvironment, r.Run, p.runtimeKey, "", ""))
		}
		if p.RuntimeReceipt != "" {
			fmt.Fprintf(w, textClockReceipt, p.RuntimeReceipt)
		}
		if p.Verification != "" {
			fmt.Fprintf(w, textShowVerification, showChangeCommand(a.stateEnvironment, p.Verification))
		}
	}
	if !out.Partial && slices.ContainsFunc(out.Progress, func(p manualProgress) bool {
		return p.Next != "verify_runtime" && p.Next != "review_plan" && p.Next != "none"
	}) {
		args := []string{"change", "--verify", r.Run, "--environment", a.stateEnvironment}
		fmt.Fprintf(w, "获准后在线复验  %s %s\n", cliPrefix(), term.ShellCommand(args))
	}
}

func verificationLabel(verified bool) string {
	if verified {
		return textEvidenceOK
	}
	return textEvidencePending
}

func observationLabel(status string) string {
	if status == "not_applicable" {
		return textEvidenceOmitted
	}
	return verificationLabel(status == "verified")
}

func (a *app) showManualReview(cmd *cobra.Command, p remediate.Plan) {
	if !a.localStandards() || !deploy.ManualOnly(p) {
		return
	}
	w := cmd.OutOrStdout()
	origin, err := repairfile.IssuedOrigin(cmd.Context(), a.remediationState(), p.Digest, a.stateEnvironment)
	if err != nil || p.StandardDigest != origin.Standard || origin.CredentialsUnbound {
		fmt.Fprintln(w, "缺少本机可接收的正式签发依据，请重新审阅及签发。")
		return
	}
	fmt.Fprintf(w, "签发来源 %s  请求 %s\n", origin.Channel, term.SingleLine(origin.Request))
	args := []string{"change", "--register-manual", p.Digest, "--confirm", p.Digest, "--ticket", "TICKET_ID", "--offline", "--environment", a.stateEnvironment}
	fmt.Fprintf(w, "核对目标、关联问题和回退步骤，经审批后在本机接收并登记  %s %s\n", cliPrefix(), term.ShellCommand(args))
}

func renderRegistrationLinks(out io.Writer, environment string, v *issueVerification) {
	if v.TrackingPartial {
		fmt.Fprintln(out, "关联登记历史不完整，请按原登记号核对。")
	}
	for _, p := range v.Registrations {
		label := progressLabels[p.Reason]
		if p.Manual && fieldReference.MatchString(p.ticket) {
			label += fmt.Sprintf(textPendingTicketLabel, p.ticket)
		}
		fmt.Fprintf(out, textShowLinkedRegistration, label, showChangeCommand(environment, p.Registration))
	}
}

// A single recheck only covers one deviation. Pin its source for the next
// step only if that deviation uniquely identifies a whole open registration.
func renderFieldRecheck(w io.Writer, environment string, v *issueVerification) {
	if v.TrackingPartial || v.State != "config_resolved" || len(v.Registrations) != 1 || v.NewRef == "" {
		return
	}
	p := v.Registrations[0]
	if !p.Manual || !p.singleFinding || p.Reason != "manual_pending" || !v.After.ObservedAt.After(p.RegisteredAt) || !fieldReference.MatchString(p.ticket) {
		return
	}
	switch {
	case v.After.Snapshot.Valid() && v.After.CollectionID == "":
		renderFieldAcceptance(w, p.Registration, p.ticket, "--snapshot", string(v.After.Snapshot), environment)
	case v.After.Snapshot == "" && runtimePin.MatchString(v.After.CollectionID):
		renderFieldAcceptance(w, p.Registration, p.ticket, "--collection-id", v.After.CollectionID, environment)
	}
}

func renderFieldAcceptance(w io.Writer, registration, ticket, flag, source, environment string) {
	args := []string{"issues", "accept", registration, "--ticket", ticket, flag, source, "--evidence", "EVIDENCE_REF", "--environment", environment}
	fmt.Fprintf(w, textFieldAccept, cliPrefix(), term.ShellCommand(args))
}
