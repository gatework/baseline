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

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/workbook"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

type checkOptions struct {
	onlineOptions
	impact                                         bool
	reviewPlans                                    []string
	offset, layerOffset                            int
	revision                                       string
	collect, details                               bool
	format, failOn, excel, bundle, save, readyFrom string
	limit                                          int
	topics, checks, nav                            []string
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
	} else if !a.env.linked && a.env.OperatorEnvironment == "" {
		cmd.Flags().StringSliceVar(&o.reviewPlans, "review-plan", nil, "试算时只读核对已签发的本机计划完整摘要，可重复，最多 20 项")
		cmd.Flags().StringVar(&o.readyFrom, "ready-from", "", "明确只选原报告指定检查项中可审阅的设备，按原快照重算所有原检查并保存新报告")
		cmd.Flags().StringVar(&o.save, "save", "", "保存本次离线正式报告，名称由 1–64 位英文字母、数字、- 或 _ 组成，首位须为字母或数字，不覆盖同名报告")
		cmd.Example += "\n  baseline check --offline --save morning"
	}
	if name == "check" {
		f := cmd.Flags()
		f.BoolVar(&o.impact, "impact", false, "在同一快照比较正式策略与候选策略，不保存报告或销项")
		f.IntVar(&o.offset, "offset", 0, "试算续页起点，须配合 --revision")
		f.IntVar(&o.layerOffset, "layer-offset", 0, "单独读取试算策略层的续页，须配合 --revision")
		f.StringVar(&o.revision, "revision", "", "试算首轮返回的查询版本")
		cmd.Example += "\n  baseline check --offline --snapshot ID --policy candidate.yml --impact --json"
	}
	if !a.env.linked {
		cmd.Example = strings.ReplaceAll(cmd.Example, "  baseline ", "  "+cliPrefix()+" ")
	}
	o.flags(cmd)
	f := cmd.Flags()
	ncli.CollectionFlags(f, &o.collect, &o.maxAge)
	f.StringVarP(&o.format, "format", "f", "table", flagFormat+"（text/table、json、matrix）")
	ncli.SetChoices(f.Lookup("format"), "table", "text", "json", "matrix")
	f.StringVar(&o.failOn, "fail-on", "", flagFailOn+"（info|low|medium|high|critical）")
	f.BoolVar(&o.details, "details", false, "列出逐项统计、问题明细及无法检查的设备")
	f.BoolVar(&o.details, "detail", false, "同 --details")
	_ = f.MarkHidden("detail")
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
	case cmd.Flags().Changed("review-plan") && (!o.impact || len(o.reviewPlans) == 0):
		return 0, usageError("--review-plan 仅供 --impact 核对已签发的计划摘要")
	case !o.impact && (cmd.Flags().Changed("offset") || cmd.Flags().Changed("layer-offset") || cmd.Flags().Changed("revision")):
		return 0, usageError("--offset、--layer-offset 和 --revision 仅供 --impact 续页")
	case cmd.Flags().Changed("save") && !validReportName(o.save):
		return 0, invalidReportName("save")
	case o.save != "" && (o.collect || cmd.Flags().Changed("policy") || o.excel != "" || o.format == "matrix"):
		return 0, usageError("--save 仅支持离线正式巡检，不能与 --collect、试算、Excel 或 matrix 同用")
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
	publication *ExportPublication    // only standalone files are visible before the CLI returns
	Collection  *bootstrap.Collection `json:"collection,omitempty"`
	Evidence    backup.Observations   `json:"evidence"`
	Summary     report.Summary        `json:"summary"`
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
	if o.save != "" && a.read.Live {
		return usageError("--save 与 --live 冲突，保存前请先完成采集")
	}
	filter, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	if cmd.Flags().Changed("ready-from") {
		r, err := a.readyReport(cmd, o)
		if err != nil {
			return err
		}
		return a.finishCheck(cmd, o, r, threshold)
	}
	if o.impact {
		return a.policyImpact(cmd, o, filter)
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
	return a.finishCheck(cmd, o, r, threshold)
}
func (a *app) finishCheck(cmd *cobra.Command, o checkOptions, r checkResult, threshold assess.Severity) error {
	var err error
	if o.save != "" {
		o.bundle, err = a.saveDestination(cmd.Context(), o.save, r.Report)
		if err != nil {
			return err
		}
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
		if err := r.finishExport(cmd.Context(), err, errBundleUncertain); err != nil {
			return a.committedFailure(cmd, r, runError(err))
		}
		if o.save == "" {
			return writeResult(cmd, receipt)
		}
		if a.json {
			return writeResult(cmd, namedReceipt(o.save, r.Environment, receipt))
		}
		if err := printSavedReport(cmd, o, receipt); err != nil {
			return err
		}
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

// Finish at the local publication boundary, before writing the receipt.
// Linked artifacts keep their pending holds until the outer directory rename.
func (r checkResult) finishExport(ctx context.Context, writeErr, uncertain error) error {
	visible := writeErr == nil || errors.Is(writeErr, uncertain)
	holdErr := r.publication.Finish(ctx, visible)
	if r.Collection != nil {
		switch {
		case holdErr != nil:
			r.Collection.Export = "hold_failed"
		case writeErr != nil:
			r.Collection.Export = "failed"
		default:
			r.Collection.Export = "published"
		}
	}
	return errors.Join(writeErr, holdErr)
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
		result.StandardDigest = ""
		result.PolicyBasis, result.PolicyDigest = policyTrial, a.trialDigest
	}
	result.Evidence, err = selection.Observations(cmd.Context(), result.Devices)
	result.Source = result.Evidence.Counts
	return result, err
}

func (r checkResult) render(cmd *cobra.Command, o checkOptions) error {
	out := cmd.OutOrStdout()
	if r.PolicyBasis == policyTrial && o.format != "json" {
		header := out
		if o.format == "matrix" {
			header = cmd.ErrOrStderr()
		}
		fmt.Fprintf(header, "候选策略试算  环境 %s  策略 SHA256 %s\n", r.Environment, r.PolicyDigest)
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
		o.nav = issueScopeArgs(cmd, o)
		if err := renderSummary(cmd.Context(), b, r.Report, r.Summary, o); err != nil {
			return runError(err)
		}
		return runError(b.Flush())
	}
}

func (a *app) exportWorkbook(ctx context.Context, path string, rep report.Report) error {
	dir, err := a.scratchDir()
	if err != nil {
		return err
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
	collected := cmd.Name() == "report" && o.collect
	if o.bundle != "" || o.excel != "" || linked != nil || collected {
		p := linked
		if collected {
			p = nil // the saved assessment already owns the reference
		} else if p == nil {
			r.publication = new(ExportPublication)
			p = r.publication
		}
		if err := a.protectReport(cmd.Context(), &r.Report, p); err != nil {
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
		err := a.exportWorkbook(cmd.Context(), o.excel, r.Report)
		if err := r.finishExport(cmd.Context(), err, workbook.ErrPublicationUncertain); err != nil {
			return fmt.Errorf("%w：写入 Excel %q 失败：%w", errRuntime, o.excel, err)
		}
		if !a.quiet {
			fmt.Fprintf(cmd.ErrOrStderr(), "Excel 报告已保存到 %s\n", sanitize(o.excel))
		}
	}
	return nil
}
