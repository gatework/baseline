package cli

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"
)

const issuePrefixLen = 12

type issueOptions struct {
	groupBy                                                     string
	from, path, batch, runtimeID, state, severity, revision, id string
	limit, offset                                               int
	includeReference                                            bool
	threshold                                                   assess.Severity
	checks, topics                                              []string
}

func cliPrefix() string {
	if strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") == "netops" {
		return "netops baseline"
	}
	return "baseline"
}

func (a *app) issuesCmd() *cobra.Command {
	group := &cobra.Command{Use: "issues", Short: "排查配置偏差、查看缺证和逐对象复验",
		Long:    "默认离线查看当前配置。--from 读取本环境命名报告，--report 读取本机 JSON 或分片目录。只有固定正式报告可用于单项复验。",
		Example: fmt.Sprintf("  %[1]s check --save morning\n  %[1]s issues reports\n  %[1]s issues summary --from morning --group-by site\n  %[1]s issues sources --select SW01\n  %[1]s issues handoff --before morning --after evening\n  %[1]s issues list --from morning --severity high\n  %[1]s issues gaps --from morning\n  %[1]s issues show ID --from morning\n  %[1]s issues recheck ID --from morning --snapshot NEW", cliPrefix())}
	for _, spec := range []struct{ name, help string }{
		{"summary", "按规则、站点、设备或平台汇总风险及证据缺口"},
		{"list", "按严重度列出对象偏差，默认只列未结项"},
		{"gaps", "列出无法判定的对象及补证方法"},
		{"show", "按问题 ID 查看判定依据、影响和核查建议"},
		{"recheck", "用明确指定的另一份证据复验原报告的一个未结问题"},
	} {
		var o issueOptions
		cmd := &cobra.Command{Use: spec.name, Short: spec.help, Args: cobra.NoArgs}
		f := cmd.Flags()
		f.StringVar(&o.from, "from", "", "当前环境命名报告，来自 check --save")
		f.StringVar(&o.path, "report", "", "本机正式报告 JSON 或分片目录")
		cmd.MarkFlagsMutuallyExclusive("from", "report")
		if spec.name == "show" || spec.name == "recheck" {
			cmd.Use += " ID"
			cmd.Args = cobra.ExactArgs(1)
		} else {
			f.IntVar(&o.limit, "limit", 20, "每页 1–100 条")
			f.IntVar(&o.offset, "offset", 0, "从第几条开始，续页使用返回的 next_offset")
			f.StringVar(&o.revision, "revision", "", "原查询版本，续页必需")
		}
		if spec.name == "gaps" {
			f.BoolVar(&o.includeReference, "include-reference", false, "同时列出仅供参考的配置，每台一行，单独统计")
		}
		if spec.name == "summary" {
			f.StringVar(&o.groupBy, "group-by", "rule", "按 rule、site、device 或 platform 汇总整个范围")
			ncli.SetChoices(f.Lookup("group-by"), "rule", "site", "device", "platform")
		}
		if spec.name == "list" {
			f.StringVar(&o.severity, "severity", "", "最低严重度（info、low、medium、high、critical）")
			f.StringVar(&o.state, "state", "open", "问题状态（open、waived、all）")
			ncli.SetChoices(f.Lookup("state"), "open", "waived", "all")
			ncli.SetChoices(f.Lookup("severity"), "info", "low", "medium", "high", "critical")
		}
		if spec.name == "recheck" {
			f.StringVar(&o.batch, "collection-id", "", "本环境中新的配置采集批次，与 --snapshot 二选一")
			f.StringVar(&o.runtimeID, "runtime-id", "", "可选，与 --collection-id 配对核验独立 SWTele 批次，仅提供离线联查建议")
		} else {
			f.StringSliceVar(&o.checks, "check", nil, "筛选检查项 ID")
			f.StringSliceVar(&o.topics, "topic", nil, "筛选检查专项")
		}
		cmd.RunE = func(c *cobra.Command, args []string) error {
			if len(args) > 0 {
				o.id = strings.ToLower(args[0])
			}
			return a.runIssues(c, o)
		}
		group.AddCommand(cmd)
	}
	if a.localStandards() {
		group.AddCommand(a.fieldCommand(false), a.fieldCommand(true))
	}
	group.AddCommand(a.issueReportsCmd(), a.issueHandoffCmd(), a.issueSourcesCmd(), a.repairPreviewCmd())
	return group
}

func (o issueOptions) saved() bool { return o.path != "" || o.from != "" }

func (a *app) validateIssues(cmd *cobra.Command, o *issueOptions) error {
	f := cmd.Flags()
	for _, name := range []string{"from", "report", "check", "topic", "revision", "severity", "snapshot", "collection-id", "select", "exclude"} {
		flag := f.Lookup(name)
		if flag == nil || !flag.Changed {
			continue
		}
		if values, ok := flag.Value.(pflag.SliceValue); ok {
			items := values.GetSlice()
			if len(items) == 0 || slices.ContainsFunc(items, func(item string) bool { return strings.TrimSpace(item) == "" }) {
				return usageError("--%s 需要指定值", name)
			}
		} else if strings.TrimSpace(flag.Value.String()) == "" {
			return usageError("--%s 需要指定值", name)
		}
	}
	if a.read.Live || a.policy != "" || a.envFile != "" {
		return usageError("issues 只读离线正式策略与证据，请去掉 --live、--env-file 和 --policy")
	}
	if o.from != "" && !validReportName(o.from) {
		return invalidReportName("from")
	}
	if err := a.validateIssueSources(cmd, o); err != nil {
		return err
	}
	if (cmd.Name() == "show" || cmd.Name() == "recheck") && !validIssueID(o.id) {
		return usageError("问题 ID 须为 12–64 位十六进制前缀，请从 issues list 复制")
	}
	return validateIssueList(cmd, o)
}

func validateIssueList(cmd *cobra.Command, o *issueOptions) error {
	if cmd.Flags().Lookup("limit") != nil {
		if o.limit < 1 || o.limit > 100 || o.offset < 0 || o.offset > 0 && o.revision == "" || o.revision != "" && !evidence.Digest(o.revision).Valid() {
			return usageError("每页 1–100 条，续页请同时提供 --offset 和原 --revision")
		}
	}
	if cmd.Name() == "summary" && !slices.Contains([]string{"rule", "site", "device", "platform"}, o.groupBy) {
		return usageError("--group-by 仅支持 rule、site、device 或 platform")
	}
	if cmd.Name() == "list" && !slices.Contains([]string{"open", "waived", "all"}, o.state) {
		return usageError("--state 仅支持 open、waived、all")
	}
	if o.severity != "" {
		severity, err := assess.ParseSeverity(o.severity)
		if err != nil {
			return usageError(errSeverity, o.severity)
		}
		o.threshold = severity
	}
	return nil
}

func (a *app) validateIssueSources(cmd *cobra.Command, o *issueOptions) error {
	f := cmd.Flags()
	if cmd.Name() == "recheck" {
		if f.Changed("runtime-id") && (!runtimePin.MatchString(o.runtimeID) || !runtimePin.MatchString(o.batch)) {
			return usageError("--runtime-id 必须和 --collection-id 一起提供有效批次 ID")
		}
		if !o.saved() || (o.batch == "") == (a.snapshotID == "") {
			return usageError("复验需要原报告 --from 或 --report，并指定 --snapshot 或 --collection-id 中的一项")
		}
		if f.Changed("select") || f.Changed("exclude") {
			return usageError("单项复验使用原报告中的问题 ID 定位，不能再筛选设备")
		}
	} else if o.saved() && a.snapshotID != "" {
		return usageError("查看报告不能同时指定 --snapshot，请使用 issues recheck 复验")
	}
	return nil
}

func validIssueID(id string) bool {
	if len(id) < issuePrefixLen || len(id) > 64 {
		return false
	}
	if len(id)%2 != 0 {
		id += "0"
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func (a *app) runIssues(cmd *cobra.Command, o issueOptions) error {
	if err := a.validateIssues(cmd, &o); err != nil {
		return err
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	a.read.Offline = true
	source, err := a.issueSource(cmd, o, sel)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	nav := o.nav(cmd)
	q := newIssueQuery(cmd.Name(), o, a.env.Now(), nav)
	result, err := q.run(ctx, source)
	if err != nil {
		return err
	}
	if cmd.Name() == "recheck" {
		if err := a.verifyIssue(ctx, o, q, result); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := result.write(cmd, a.json, nav); err != nil {
		return runError(err)
	}
	switch result.ResultStatus() {
	case "partial":
		return errIncomplete
	case "findings":
		return errFindings
	}
	return nil
}

type issueVisitor func(report.Device, []report.Check) error

// A nil selection means that the device only contributes to the archived
// report totals. No additional inventory members or live sources are read.
type issueScope struct {
	all, selected []report.Check
}

type scopedIssueVisitor func(string, report.Device, issueScope) error
type issueScan func(context.Context, scopedIssueVisitor) (Assessment, error)

func (a *app) issueSource(cmd *cobra.Command, o issueOptions, sel device.Selector) (issueScan, error) {
	ctx := cmd.Context()
	if o.saved() {
		return a.issueArchive(ctx, o, sel)
	}
	opts := checkOptions{topics: o.topics, checks: o.checks}
	ids, err := a.checkIDs(ctx, opts)
	if err != nil {
		return nil, err
	}
	check, err := a.runCheck(cmd, opts, sel, ids)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, visit scopedIssueVisitor) (Assessment, error) {
		for i := range check.Devices {
			if err := ctx.Err(); err != nil {
				return Assessment{}, err
			}
			if err := visit(check.Environment, check.Devices[i], issueScope{all: check.Checks, selected: check.Checks}); err != nil {
				return Assessment{}, err
			}
		}
		return Assessment{Report: check.Report, Partial: check.partial()}, nil
	}, nil
}

func (a *app) issueArchive(ctx context.Context, o issueOptions, sel device.Selector) (issueScan, error) {
	var dir, ref string
	var env string
	var original evidence.Digest
	var members *device.Inventory
	var err error
	if o.from != "" || o.batch != "" || a.snapshotID != "" {
		_, env, members, err = a.snapshotInventory(ctx)
		if err != nil {
			return nil, runError(err)
		}
		if members == nil {
			return nil, usageError("请指定报告所属的 --environment")
		}
	} else {
		env = cmp.Or(a.read.Environment, a.env.Environ["GATEWORK_ENVIRONMENT"])
		if env == "" {
			env, original, err = localReportEnvironment(ctx, o.path)
			if err != nil {
				return nil, err
			}
		}
	}
	if o.from != "" {
		dir, ref, err = a.namedReport(env, o.from)
		if err != nil {
			return nil, err
		}
	}
	return o.scanArchive(sel, dir, ref, env, members, original), nil
}

func (o issueOptions) scanArchive(sel device.Selector, dir, ref, env string, members *device.Inventory, original evidence.Digest) issueScan {
	return func(ctx context.Context, visit scopedIssueVisitor) (Assessment, error) {
		var selected []report.Check
		var matchErr error
		accept := func(d report.Device, checks []report.Check) error {
			if selected == nil {
				selected, matchErr = o.archivedChecks(checks)
				if matchErr != nil {
					return matchErr
				}
			}
			scope := issueScope{all: checks}
			if sel.Match(d.Device) {
				scope.selected = selected
			}
			return visit(cmp.Or(env, d.Source.Environment), d, scope)
		}
		var archive Assessment
		var err error
		if o.from != "" {
			archive, err = VisitAssessment(ctx, dir, ref, env, members, accept)
		} else {
			archive, err = visitLocalReport(ctx, o.path, reportBinding{environment: env, members: members, historical: members == nil}, accept)
		}
		if matchErr != nil {
			return Assessment{}, matchErr
		}
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return Assessment{}, err
			}
			return Assessment{}, runError(fmt.Errorf("无法读取报告，请核对环境、报告名称和完整性：%w", err))
		}
		if original != "" && archive.Digest != original {
			return Assessment{}, usageError("读取期间报告已变化")
		}
		if archive.Report.PolicyBasis == policyTrial || archive.Report.PolicyDigest != "" {
			return Assessment{}, usageError("试算报告请使用 explain --report 复核")
		}
		if members != nil && (archive.Report.PolicyBasis != policyFormal || archive.Report.Environment != env) {
			return Assessment{}, usageError("单项复验需要当前环境的正式报告")
		}
		return archive, nil
	}
}

func localReportEnvironment(ctx context.Context, path string) (string, evidence.Digest, error) {
	var env string
	// An external document can put its environment after devices. Resolve it
	// once without retaining device rows or assigning provenance to old evidence.
	meta, err := visitLocalReport(ctx, path, reportBinding{historical: true}, func(d report.Device, _ []report.Check) error {
		if d.Source.Environment != "" {
			if env != "" && env != d.Source.Environment {
				return rejectedReport("report_environment_mismatch", "报告包含多个环境")
			}
			env = d.Source.Environment
		}
		return nil
	})
	if err != nil {
		return "", "", runError(err)
	}

	return cmp.Or(meta.Report.Environment, env), meta.Digest, nil
}

func (o issueOptions) archivedChecks(checks []report.Check) ([]report.Check, error) {
	if len(o.checks)+len(o.topics) == 0 {
		return checks, nil
	}
	metas := make([]assess.Meta, len(checks))
	for i, c := range checks {
		metas[i].ID = c.ID
	}
	ids, err := o.selectedChecks(metas)
	if err != nil {
		return nil, err
	}
	selected := make([]report.Check, 0, len(ids))
	for _, c := range checks {
		if slices.Contains(ids, c.ID) {
			selected = append(selected, c)
		}
	}
	return selected, nil
}

func issueScopeArgs(cmd *cobra.Command, o checkOptions) []string {
	return issueOptions{from: o.save, topics: o.topics, checks: o.checks}.nav(cmd)
}

func (o issueOptions) nav(cmd *cobra.Command) []string {
	var args []string
	f := cmd.Flags()
	for _, flag := range []string{"environment", "settings", "no-settings"} {
		if opt := f.Lookup(flag); opt != nil && opt.Changed {
			args = append(args, "--"+flag+"="+opt.Value.String())
		}
	}
	if o.from != "" {
		args = append(args, "--from", o.from)
	} else if o.path != "" {
		args = append(args, "--report", o.path)
	} else if f.Changed("snapshot") {
		args = append(args, "--snapshot", f.Lookup("snapshot").Value.String())
	}
	if cmd.Name() == "check" && o.saved() {
		return args
	}
	for _, name := range []string{"select", "exclude"} {
		if flag := f.Lookup(name); flag != nil && flag.Changed {
			values, ok := flag.Value.(pflag.SliceValue)
			if !ok {
				continue
			}
			for _, v := range values.GetSlice() {
				args = append(args, "--"+name, v)
			}
		}
	}
	for _, v := range o.topics {
		args = append(args, "--topic", v)
	}
	for _, v := range o.checks {
		args = append(args, "--check", v)
	}
	return args
}

func issueCommand(action string, args ...string) string {
	return cliPrefix() + " " + term.ShellCommand(append([]string{"issues", action}, args...))
}
