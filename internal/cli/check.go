package cli

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/workbook"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

type checkOptions struct {
	onlineOptions
	collect, details              bool
	format, failOn, excel, bundle string
	limit                         int
	topics, checks                []string
}

func (a *app) checkCmd(name string) *cobra.Command {
	var o checkOptions
	cmd := &cobra.Command{
		Use: name, Short: shortCheck, Args: cobra.NoArgs, Example: checkExamples,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.check(cmd, o) },
	}
	if name == "report" {
		cmd.Short = "生成设备或专项合规报表"
		cmd.Flags().StringVar(&o.bundle, "bundle", "", "将正式报告按设备分片发布到新目录，返回清单摘要")
		cmd.Example = "  baseline report --topic snmp --export SNMP合规.xlsx"
	}
	o.flags(cmd)
	f := cmd.Flags()
	ncli.CollectionFlags(f, &o.collect, &o.maxAge)
	f.StringVarP(&o.format, "format", "f", "table", flagFormat+"（text/table、json、matrix）")
	f.StringVar(&o.failOn, "fail-on", "", flagFailOn+"（info|low|medium|high|critical）")
	f.BoolVar(&o.details, "details", false, "列出逐项统计、问题明细及无法检查的设备")
	f.IntVar(&o.limit, "limit", 50, "显示问题明细的条数（0 为全部，显式指定会展开明细）")
	f.StringSliceVar(&o.topics, "topic", nil, flagTopic)
	f.StringSliceVar(&o.checks, "check", nil, "仅执行指定检查项 ID，可重复或用逗号分隔")
	f.StringVar(&o.excel, "export", "", "将本次范围内的完整结果导出到 .xlsx 文件")
	return cmd
}

func (o checkOptions) validate(cmd *cobra.Command) (assess.Severity, error) {
	if err := ncli.ValidateCollection(o.collect, o.maxAge); err != nil {
		return 0, err
	}
	switch {
	case cmd.Flags().Changed("bundle") && (o.bundle == "" || o.excel != "" || o.format != "json" || cmd.Flags().Changed("policy")):
		return 0, usageError("--bundle 需要新目录和 --json，不能与试算或 Excel 导出同用")
	case o.format != "table" && o.format != "json" && o.format != "matrix":
		return 0, usageError(errFormat, o.format)
	case o.limit < 0:
		return 0, usageError("--limit 必须大于或等于 0")
	case cmd.Flags().Changed("export") && !strings.EqualFold(filepath.Ext(o.excel), ".xlsx"):
		return 0, usageError("--export 需要 .xlsx 文件路径")
	case cmd.Flags().Changed("topic") && len(o.topics) == 0, cmd.Flags().Changed("check") && len(o.checks) == 0:
		return 0, usageError("--topic 和 --check 需要指定名称")
	}
	if o.failOn == "" {
		return assess.SeverityUnset, nil
	}
	s, err := assess.ParseSeverity(o.failOn)
	if err != nil {
		return 0, usageError(errSeverity, o.failOn)
	}
	return s, nil
}

type checkResult struct {
	report.Report
	Collection *bootstrap.Collection `json:"collection,omitempty"`
	Evidence   backup.Observations   `json:"evidence"`
	Summary    report.Summary        `json:"summary"`
}

// ResultLimitAction gives local callers an offline export route without
// replaying collection flags, selectors, private arguments or paths.
func (r checkResult) ResultLimitAction() map[string]any {
	return map[string]any{"kind": "operator_cli", "command": "baseline report", "flags": []string{"--offline", "--json", "--bundle"}, "requires": "pinned_configuration"}
}

func (a *app) check(cmd *cobra.Command, o checkOptions) error {
	if a.json {
		o.format = "json"
	}
	if o.format == "text" {
		o.format = "table"
	}
	o.details = o.details || cmd.Flags().Changed("limit")
	threshold, err := o.validate(cmd)
	if err != nil {
		return err
	}
	filter, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	ids, err := a.checkIDs(cmd.Context(), o)
	if err != nil {
		return err
	}
	r, err := a.runCheck(cmd, o, filter, ids)
	if r.Collection != nil && r.Collection.Path != "" && o.format != "json" && cmd.Context().Err() == nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "采集目录：%s\n", sanitize(cmp.Or(r.Collection.Latest, r.Collection.Path)))
	}
	if err != nil {
		return a.committedFailure(cmd, r, err)
	}
	if err := a.publishCheck(cmd, o, &r); err != nil {
		return a.committedFailure(cmd, r, err)
	}
	if err := a.writeCheck(cmd, o, r); err != nil {
		return err
	}
	switch {
	case r.partial():
		return errIncomplete
	case threshold != assess.SeverityUnset && r.Highest() >= threshold:
		return errFindings
	}
	return nil
}

func (r checkResult) partial() bool {
	return r.Incomplete() > 0 || r.Summary.Checks.Errors > 0 || r.Summary.Checks.MissingEvidence > 0 || r.Source.Available < r.Source.Selected
}

func (a *app) writeCheck(cmd *cobra.Command, o checkOptions, r checkResult) error {
	if o.bundle != "" {
		state := "ok"
		if r.partial() {
			state = "partial"
		} else if r.Summary.OpenFindings > 0 {
			state = "findings"
		}
		receipt, err := publishBundle(cmd.Context(), o.bundle, r.Report, state)
		if err != nil {
			return a.committedFailure(cmd, r, runError(err))
		}
		return writeResult(cmd, receipt)
	}
	targets := make([]receipt, 0, len(r.Devices))
	for _, d := range r.Devices {
		targets = append(targets, receipt{d.Device, d.Vendor, d.Source, d.Error})
	}
	if err := a.writeObserved(cmd, r, targets); err != nil {
		return err
	}
	if !a.json {
		return r.render(cmd, o)
	}
	return nil
}

func (a *app) committedFailure(cmd *cobra.Command, r checkResult, err error) error {
	if linked := exporting(cmd.Context()); linked != nil {
		linked.Blocked = true
	}
	if r.Collection == nil || r.Collection.ID == "" {
		return err
	}
	if a.json {
		r.Summary = r.Report.Summary()
		if e := writeResult(cmd, r); e != nil {
			return e
		}
	} else {
		fmt.Fprintln(cmd.ErrOrStderr(), "已保存批次", r.Collection.ID, sanitize(err.Error()))
	}
	return errIncomplete
}

func (a *app) checkIDs(ctx context.Context, o checkOptions) ([]assess.RuleID, error) {
	if len(o.topics)+len(o.checks) == 0 {
		return nil, nil
	}
	cat, err := loadCatalog(ctx, a)
	if err != nil {
		return nil, err
	}
	return workflow.SelectChecks(cat.Metas(), o.topics, o.checks)
}

func (a *app) runCheck(cmd *cobra.Command, o checkOptions, sel device.Selector, ids []assess.RuleID) (checkResult, error) {
	var progress *onlineProgress
	if o.collect {
		progress = newOnlineProgress(cmd.Context(), a.progressOutput(cmd), a.env.Environ["TERM"] == "dumb")
		defer progress.Close()
	}
	app, collected, err := a.checkSource(cmd, o.onlineOptions, sel, progress)
	result := checkResult{Collection: collected}
	if err != nil {
		return result, err
	}
	selection, err := app.Runner.Select(cmd.Context(), sel)
	if errors.Is(err, fs.ErrNotExist) {
		return result, fmt.Errorf("%w：没有可读的配置备份，请使用 baseline collect 或 cache import DIR", errRuntime)
	}
	if err != nil {
		return result, fmt.Errorf("%w：%w", errRuntime, err)
	}
	targets := selection.Devices()
	var events batch.Events[report.Device]
	if progress != nil {
		events = progress.checkEvents(len(targets))
	}
	result.Report, err = app.Runner.CheckSelection(cmd.Context(), selection, ids, events)
	if err != nil {
		return result, err
	}
	if collected != nil && collected.ID != "" {
		for i := range result.Devices {
			result.Devices[i].Source.BatchID = collected.ID
		}
	}
	if len(result.Devices) > 0 {
		result.Environment = result.Devices[0].Source.Environment
		for _, d := range result.Devices {
			if d.Source.Environment != result.Environment {
				return result, errors.New("报告包含不同环境的配置证据")
			}
		}
		if result.Environment != "" {
			result.PolicyBasis = policyFormal
		}
	}
	if a.env.OperatorEnvironment != "" {
		result.Environment, result.PolicyBasis = a.env.OperatorEnvironment, policyFormal
	}
	if a.trialDigest.Valid() {
		result.PolicyBasis, result.PolicyDigest = policyTrial, a.trialDigest
	}
	result.Evidence, err = selection.Observations(cmd.Context(), result.Devices)
	result.Source = result.Evidence.Counts
	return result, err
}

func (r checkResult) render(cmd *cobra.Command, o checkOptions) error {
	out := cmd.OutOrStdout()
	if r.PolicyBasis == policyTrial && o.format != "json" {
		fmt.Fprintf(out, "候选策略试算  环境 %s  策略 SHA256 %s\n", r.Environment, r.PolicyDigest)
	}
	if o.format != "json" && r.Source.Selected > len(r.Devices) {
		fmt.Fprintf(cmd.ErrOrStderr(), "备份清单 %d 条，可识别设备 %d 台（无效 %d，冲突 %d）\n",
			r.Source.Selected, len(r.Devices), r.Source.Invalid, r.Source.Conflicts)
	}
	switch o.format {
	case "json":
		return writeResult(cmd, r)
	case "matrix":
		return runError(renderMatrix(out, r.Report))
	default:
		b := bufio.NewWriter(out)
		if !r.Evidence.Newest.IsZero() {
			fmt.Fprintf(b, "配置观测时间 %s 至 %s\n", r.Evidence.Oldest.Local().Format("2006-01-02 15:04:05"), r.Evidence.Newest.Local().Format("2006-01-02 15:04:05"))
		}
		if err := renderSummary(b, r.Report, r.Summary, o); err != nil {
			return runError(err)
		}
		return runError(b.Flush())
	}
}

func (a *app) exportWorkbook(ctx context.Context, path string, rep report.Report) error {
	layout := a.runtimeEnv()
	dir := layout.TempDir("")
	if dir != "" {
		if err := layout.CheckPath(dir); err != nil {
			return err
		}
		if err := disk.PrepareDir(dir); err != nil {
			return err
		}
	}
	return workbook.WriteWithTempDir(ctx, path, dir, rep)
}

func (a *app) publishCheck(cmd *cobra.Command, o checkOptions, r *checkResult) error {
	if err := a.recordAssessment(cmd.Context(), *r); err != nil {
		if r.Collection != nil {
			r.Collection.Assessment = "failed"
		}
		return err
	}
	if r.Collection != nil && r.Collection.ID != "" {
		r.Collection.Assessment = "published"
	}
	r.Summary = r.Report.Summary()
	linked := exporting(cmd.Context())
	if o.bundle != "" || o.excel != "" || linked != nil || cmd.Name() == "report" && o.collect {
		if err := a.protectReport(cmd.Context(), &r.Report); err != nil {
			if r.Collection != nil {
				r.Collection.Export = "hold_failed"
			}
			return err
		}
	}
	if linked != nil {
		linked.ReportID = r.ReportID
		if r.Collection != nil {
			r.Collection.Path, r.Collection.Latest = "", ""
		}
	}
	if o.excel != "" {
		if err := a.exportWorkbook(cmd.Context(), o.excel, r.Report); err != nil {
			if r.Collection != nil {
				r.Collection.Export = "failed"
			}
			return fmt.Errorf("%w：写入 Excel %q 失败：%w", errRuntime, o.excel, err)
		}
		if r.Collection != nil {
			r.Collection.Export = "published"
		}
		if !a.quiet {
			fmt.Fprintf(cmd.ErrOrStderr(), "Excel 报告已保存到 %s\n", sanitize(o.excel))
		}
	}
	return nil
}
