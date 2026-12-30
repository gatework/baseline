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
		return writeChangeResult(cmd, "show", out)
	}
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, "登记 %s  计划 %s  工单 %s  接收人 %s\n", r.Run, r.Plan, term.SingleLine(r.Ticket), term.SingleLine(r.Actor))
	if r.Source != nil {
		fmt.Fprintf(w, "签发来源 %s  请求 %s\n", term.SingleLine(r.Source.Channel), term.SingleLine(r.Source.Request))
	}
	fmt.Fprintln(w, "登记时未连接设备。以下为独立复验记录。")
	if out.Partial {
		fmt.Fprintln(w, "验收历史不完整，请核对原记录。")
	}
	for _, p := range out.Progress {
		fmt.Fprintf(w, "  %s  %s  配置 %t  运行 %s  业务 %s  持久化 %t\n", term.SingleLine(p.Device), progressLabels[p.Reason], p.Config, p.Runtime, p.Business, p.Persisted)
		if p.RuntimeOperation == "netops.clock.check" && p.Next != "review_plan" {
			args := []string{"netops", "clock-check", "--environment", a.stateEnvironment, "--device-key", p.runtimeKey, "--configuration-id", "CONFIGURATION_ID", "--runtime-id", "RUNTIME_ID"}
			fmt.Fprintf(w, "    人工核对同步与来源，填入同设备配置和运行批次  %s\n", term.ShellCommand(args))
		}
		if p.Verification != "" {
			fmt.Fprintf(w, "    查看复验  %s change --show %s\n", cliPrefix(), p.Verification)
		}
	}
	if slices.ContainsFunc(out.Progress, func(p manualProgress) bool {
		return p.Next != "verify_runtime" && p.Next != "review_plan" && p.Next != "none"
	}) {
		args := []string{"change", "--verify", r.Run, "--environment", a.stateEnvironment}
		fmt.Fprintf(w, "获准后在线复验  %s %s\n", cliPrefix(), term.ShellCommand(args))
	}
	return nil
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

func renderRegistrationLinks(out io.Writer, v *issueVerification) {
	if v.TrackingPartial {
		fmt.Fprintln(out, "关联登记历史不完整，请按原登记号核对。")
	}
	for _, p := range v.Registrations {
		fmt.Fprintf(out, "独立变更验收  %s  %s change --show %s\n", progressLabels[p.Reason], cliPrefix(), p.Registration)
	}
}
