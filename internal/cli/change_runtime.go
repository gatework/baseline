package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/remediate"
)

type clockOptions struct {
	registration, key, configuration, runtime string
}

func (o *clockOptions) flags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&o.registration, "verify-runtime", "", flagVerifyRuntime)
	f.StringVar(&o.key, "device-key", "", flagClockDevice)
	f.StringVar(&o.configuration, "configuration-id", "", flagClockConfig)
	f.StringVar(&o.runtime, "runtime-id", "", flagClockRuntime)
	cmd.Example += "\n  netops baseline change --verify-runtime REGISTRATION_ID --offline"
}

func (o *clockOptions) validate(cmd *cobra.Command) error {
	f := cmd.Flags()
	if !f.Changed("verify-runtime") {
		if f.Changed("device-key") || f.Changed("configuration-id") || f.Changed("runtime-id") {
			return usageError(textClockMissingAction)
		}
		return nil
	}
	ncli.SetResultSchema(cmd, "baseline.change.verify_runtime.v1")
	if !attemptID(o.registration) {
		return usageError(textClockRegistrationID)
	}
	if f.Changed("device-key") && !evidence.Digest(o.key).Valid() {
		return usageError(textClockDeviceKey)
	}
	if f.Changed("configuration-id") || f.Changed("runtime-id") {
		if !runtimePin.MatchString(o.configuration) || !runtimePin.MatchString(o.runtime) || o.configuration == o.runtime {
			return usageError(textClockPairRequired)
		}
	}
	return nil
}

type clockDevice struct {
	ID     string `json:"device"`
	Key    string `json:"device_key"`
	reason string
}

type clockOutcome struct {
	bootstrap.ClockResult
	Registration string        `json:"registration_id"`
	Key          string        `json:"device_key,omitempty"`
	Devices      []clockDevice `json:"devices,omitempty"`
	Receipt      string        `json:"runtime_receipt_id,omitempty"`
	Verification string        `json:"verification_id,omitempty"`
	Status       string        `json:"status"`
	// Terminal follow-ups preserve explicit inputs independently of the
	// result. Requested pins are not themselves observations or evidence.
	requested  bootstrap.ClockPins
	verifiedAt time.Time
}

func (out clockOutcome) ResultStatus() string {
	if out.Receipt != "" {
		return "ok"
	}
	return "partial"
}

func clockCommand(env, registration, key, configuration, runtime string) string {
	args := []string{"netops", "baseline", "change", "--verify-runtime", registration, "--environment", env, "--device-key", key, "--offline"}
	if configuration != "" {
		args = append(args, "--configuration-id", configuration, "--runtime-id", runtime)
	}
	return term.ShellCommand(args)
}

func (a *app) clockProgress(ctx context.Context, o clockOptions, plan string) ([]manualProgress, error) {
	var rows []manualProgress
	f := progressFilter{env: a.stateEnvironment, registration: o.registration, plan: plan, at: a.env.Now()}
	partial := a.walkProgress(ctx, f, func(d device.Device, p manualProgress) {
		if p.RuntimeOperation == "netops.clock.check" && (o.key == "" || o.key == p.runtimeKey) {
			p.Device = d.ID
			rows = append(rows, p)
		}
	})
	if partial || len(rows) == 0 {
		return nil, usageError(textClockHistory)
	}
	return rows, nil
}

func (a *app) verifyClock(cmd *cobra.Command, o clockOptions) error {
	ctx := cmd.Context()
	if !a.localStandards() || operator.ManagedActor(ctx) != "" || a.env.InspectClock == nil {
		return usageError(textClockLocalOnly)
	}
	a.read.Offline = true
	r, err := deploy.Show(ctx, a.remediationState(), o.registration)
	if err != nil || r.Operation != deploy.ManualRegistration || !r.VerificationSource() || !evidence.Digest(r.Plan).Valid() {
		return usageError(textClockWrongOrigin)
	}
	out := clockOutcome{Registration: o.registration, Status: "pending"}
	out.requested = bootstrap.ClockPins{Configuration: o.configuration, Runtime: o.runtime}
	rows, err := a.clockProgress(ctx, o, r.Plan)
	if err != nil {
		return err
	}
	if len(rows) > 1 {
		out.Reason = "multiple_devices"
		for _, p := range rows {
			out.Devices = append(out.Devices, clockDevice{ID: p.Device, Key: p.runtimeKey, reason: p.Reason})
		}
		return a.renderClock(cmd, out)
	}
	p := rows[0]
	out.Key, out.Verification = p.runtimeKey, p.Verification
	out.verifiedAt = p.VerifiedAt
	switch p.Reason {
	case "verified":
		return a.existingClock(cmd, o, p, r.Plan, out)
	case "runtime_pending":
		// An NTP read cannot replace configuration, business or save verification.
	default:
		out.Reason = p.Reason
		return a.renderClock(cmd, out)
	}
	plan, err := a.loadRepair(cmd, r.Plan)
	if err != nil {
		return err
	}
	idx := slices.IndexFunc(plan.Devices, func(d remediate.DevicePlan) bool { return d.Device.ID == p.Device })
	check, err := deploy.Show(ctx, a.remediationState(), p.Verification)
	if err != nil || idx < 0 || check.Origin != r.Run || check.Plan != plan.Digest || check.Devices[p.Device] == nil {
		return runError(errFieldReceipt)
	}
	h, err := a.reviewHistory(ctx)
	if err != nil {
		return runError(err)
	}
	selection := bootstrap.RuntimeSelection{At: a.env.Now().UTC(), Layout: a.runtimeEnv(), Configuration: o.configuration, Runtime: o.runtime}
	review := bootstrap.ClockReview{Device: plan.Devices[idx], VerifiedAt: p.VerifiedAt, Observed: check.Devices[p.Device].Observed, Aliases: a.resolved.Vendors, Inspect: a.env.InspectClock}
	out.ClockResult, err = h.CheckClock(ctx, selection, review)
	if err != nil {
		return runError(err)
	}
	if out.Reason == "" && out.Evidence != nil {
		if err = a.saveClock(ctx, p, plan, review, selection.At, &out); err != nil {
			return runError(err)
		}
	}
	return a.renderClock(cmd, out)
}

func (a *app) renderClock(cmd *cobra.Command, out clockOutcome) error {
	if a.json {
		if err := writeChangeResult(cmd, "verify_runtime", out); err != nil {
			return err
		}
	} else {
		w := cmd.OutOrStdout()
		switch out.Reason {
		case "":
			fmt.Fprintf(w, textClockVerified, out.Key, out.Receipt)
			fmt.Fprintf(w, textClockRegistrationProgress, showChangeCommand(a.stateEnvironment, out.Registration))
		case "multiple_devices":
			out.renderDevices(w, a.stateEnvironment)
		case "multiple_pairs":
			fmt.Fprintln(w, textClockMultiplePairs)
			for i, pair := range out.Candidates {
				fmt.Fprintf(w, textClockCandidate, i+1, term.SingleLine(pair.Configuration), term.SingleLine(pair.Runtime))
				fmt.Fprintf(w, textClockInspectPair, clockInspectCommand(a.stateEnvironment, out.Key, pair))
				fmt.Fprintf(w, textClockSavePair, clockCommand(a.stateEnvironment, out.Registration, out.Key, pair.Configuration, pair.Runtime))
			}
		case "selection_incomplete", "before_verification", "configuration_missing", "runtime_missing", "member_unavailable":
			out.renderMissing(w, a.stateEnvironment)
		case "clock_not_synchronized":
			fmt.Fprintln(w, textClockUnsynced)
		case "clock_source_unverified":
			fmt.Fprintln(w, textClockNoSource)
		default:
			if label := progressLabels[out.Reason]; label != "" {
				fmt.Fprintf(w, textClockReviewFirst, label, showChangeCommand(a.stateEnvironment, out.Registration))
			} else {
				fmt.Fprintln(w, runtimeReason(out.Reason))
			}
		}
		if out.Reason != "" && out.Evidence != nil {
			fmt.Fprintf(w, textClockInspectPair, clockInspectCommand(a.stateEnvironment, out.Key, out.Evidence.ClockPins))
		}
	}
	if out.Receipt == "" {
		return errIncomplete
	}
	return nil
}

func clockInspectCommand(env, key string, pair bootstrap.ClockPins) string {
	return term.ShellCommand([]string{"netops", "clock-check", "--environment", env, "--device-key", key,
		"--configuration-id", pair.Configuration, "--runtime-id", pair.Runtime})
}

func (out clockOutcome) renderDevices(w io.Writer, env string) {
	if slices.ContainsFunc(out.Devices, func(d clockDevice) bool { return d.reason == "runtime_pending" }) {
		fmt.Fprintln(w, textClockMultipleDevices)
	}
	for _, d := range out.Devices {
		fmt.Fprintf(w, "  %s  %s\n", term.SingleLine(d.ID), progressLabels[d.reason])
		if d.reason == "runtime_pending" {
			fmt.Fprintf(w, textClockReview, clockCommand(env, out.Registration, d.Key, out.requested.Configuration, out.requested.Runtime))
		}
	}
	fmt.Fprintf(w, textClockRegistrationProgress, showChangeCommand(env, out.Registration))
}

func (out clockOutcome) renderMissing(w io.Writer, env string) {
	switch out.Reason {
	case "selection_incomplete":
		fmt.Fprintln(w, textClockSelectionIncomplete)
	case "member_unavailable":
		fmt.Fprintln(w, textClockMemberMissing)
	default:
		fmt.Fprintln(w, textClockMissingPair)
	}
	fmt.Fprintf(w, textClockEvidenceTime, out.verifiedAt.UTC().Format(time.RFC3339Nano))
	current := func(module, dimension string) string {
		return term.ShellCommand([]string{"netops", "evidence", module + ".current", "--environment", env, "--device-key", out.Key,
			"--dimension", dimension, "--json"})
	}
	if out.Reason != "runtime_missing" {
		fmt.Fprintf(w, textClockInspectConfig, current("baseline", "configuration"))
	}
	if out.Reason != "configuration_missing" && out.Reason != "before_verification" {
		fmt.Fprintf(w, textClockInspectRuntime, current("swtele", "ntp"))
	}
	if out.Reason == "selection_incomplete" {
		fmt.Fprintf(w, textClockSelectPair, clockCommand(env, out.Registration, out.Key, textClockConfigSlot, textClockRuntimeSlot))
		return
	}
	if out.requested.Configuration != "" {
		fmt.Fprintln(w, textClockKeepPair)
	}
	fmt.Fprintf(w, textClockRetry, clockCommand(env, out.Registration, out.Key, out.requested.Configuration, out.requested.Runtime))
}

// A clock acceptance is a separate immutable fact. Neither registration nor
// device execution is rewritten. A later verification uses a separate key.
type clockReceipt struct {
	Registration string                  `json:"registration_id"`
	Verification string                  `json:"verification_id"`
	Environment  string                  `json:"environment"`
	Plan         string                  `json:"plan"`
	Standard     evidence.Digest         `json:"standard_sha256"`
	Key          string                  `json:"device_key"`
	Readback     evidence.Digest         `json:"readback_sha256"`
	Actor        string                  `json:"actor"`
	At           time.Time               `json:"checked_at"`
	Evidence     bootstrap.ClockEvidence `json:"evidence"`
}

func (v *manualProgress) clockPath(plan string) string {
	return "runtime/" + plan + "/" + v.Registration + "/" + v.Verification + "/" + v.runtimeKey + ".json"
}

func (v *manualProgress) applyClockReceipt(ctx context.Context, path string, plan remediate.Plan, d remediate.DevicePlan, check deploy.Report, at time.Time, layout nboot.Env) {
	files, err := store.OpenExisting(path)
	if err != nil {
		v.block("receipt_unverified", "review_plan")
		return
	}
	var r clockReceipt
	sum, err := loadField(ctx, files, v.clockPath(plan.Digest), &r)
	missing := errors.Is(err, store.ErrNotFound)
	e := r.Evidence
	dr := check.Devices[d.Device.ID]
	if !missing && (err != nil || dr == nil || !r.Readback.Valid() || r.Readback != dr.Observed || r.Actor == "" || r.Environment != plan.Environment ||
		r.Plan != plan.Digest || r.Standard != plan.StandardDigest || r.Registration != v.Registration || r.Verification != check.Run || r.Key != v.runtimeKey ||
		r.At.IsZero() || r.At.After(at) || !e.ConfigAt.After(check.RecordedAt) || e.Window.First.Before(e.ConfigAt) || e.Window.Last.After(r.At) ||
		e.Window.Last.Sub(e.ConfigAt) > 5*time.Minute || e.Sync != "synchronized" || e.Source != "matched" || e.Window.Reason != "" ||
		e.CheckSources(ctx, layout, r.Environment, r.Key, sum) != nil) {
		v.block("receipt_unverified", "review_plan")
		return
	}
	// A newer change invalidates the verification even before the first
	// receipt. Keep the queue and the offline acceptance command in sync.
	if gap, err := bootstrap.ClockBoundary(ctx, layout, plan.Environment, v.runtimeKey, check.RecordedAt); err != nil || gap != "" {
		v.block("verification_incomplete", "verify_change")
		return
	}
	if missing {
		return
	}
	v.Runtime, v.RuntimeReceipt = "verified", string(sum)
	v.block("verified", "none")
}

func (a *app) existingClock(cmd *cobra.Command, o clockOptions, p manualProgress, plan string, out clockOutcome) error {
	s, err := store.OpenExisting(a.remediationState())
	if err != nil {
		return runError(err)
	}
	var receipt clockReceipt
	sum, err := loadField(cmd.Context(), s, p.clockPath(plan), &receipt)
	if err != nil || string(sum) != p.RuntimeReceipt {
		return runError(errFieldReceipt)
	}
	if o.configuration != "" && (receipt.Evidence.Configuration != o.configuration || receipt.Evidence.Runtime != o.runtime) {
		return usageError(textClockNoReplacement)
	}
	out.Receipt, out.Status, out.Evidence = string(sum), "verified", &receipt.Evidence
	return a.renderClock(cmd, out)
}

func (a *app) saveClock(ctx context.Context, p manualProgress, plan remediate.Plan, q bootstrap.ClockReview, at time.Time, out *clockOutcome) error {
	actor, err := a.standardActor(ctx)
	if err != nil {
		return err
	}
	s, err := store.OpenExisting(a.remediationState())
	if err != nil {
		return err
	}
	name := p.clockPath(plan.Digest)
	lock, err := s.Lock(ctx, name, 5*time.Second)
	if err != nil {
		return err
	}
	defer lock.Close()
	rows, err := a.clockProgress(ctx, clockOptions{registration: p.Registration, key: p.runtimeKey}, plan.Digest)
	if err != nil || len(rows) != 1 || rows[0].Verification != p.Verification {
		return errFieldReceipt
	}
	gap, err := bootstrap.ClockBoundary(ctx, a.runtimeEnv(), plan.Environment, p.runtimeKey, p.VerifiedAt)
	if err != nil {
		return err
	}
	if gap != "" || rows[0].Reason == "verification_incomplete" {
		out.ClockResult = bootstrap.ClockResult{Reason: "verification_incomplete"}
		return nil
	}
	r := clockReceipt{Registration: p.Registration, Verification: p.Verification, Plan: plan.Digest, Standard: plan.StandardDigest,
		Environment: plan.Environment, Key: p.runtimeKey, Readback: q.Observed, Actor: actor, At: at, Evidence: *out.Evidence}
	var existing clockReceipt
	id, err := loadField(ctx, s, name, &existing)
	switch {
	case errors.Is(err, store.ErrNotFound) && rows[0].Reason == "runtime_pending":
		id, err = fieldDigest(r)
		if err != nil {
			return err
		}
		if err = a.protect(ctx, r.Environment, bootstrap.ClockHoldKind, string(id), []string{r.Evidence.Configuration, r.Evidence.Runtime}); err != nil {
			return err
		}
		if err = publishField(ctx, s, name, r); err != nil {
			return err
		}
	case err == nil && rows[0].RuntimeReceipt == string(id) && existing.Evidence.ClockPins == r.Evidence.ClockPins:
	default:
		return errFieldReceipt
	}
	out.Status, out.Receipt = "verified", string(id)
	return nil
}
