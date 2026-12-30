package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"
)

type sourceList struct {
	Environment string                      `json:"environment"`
	DeviceKey   string                      `json:"device_key"`
	ReportRef   string                      `json:"report_ref,omitempty"`
	Finding     string                      `json:"finding_id,omitempty"`
	Reason      string                      `json:"reason_code,omitempty"`
	Total       int                         `json:"total"`
	Eligible    int                         `json:"eligible"`
	Partial     bool                        `json:"partial"`
	Revision    evidence.Digest             `json:"revision"`
	Offset      int                         `json:"offset"`
	Next        int                         `json:"next_offset,omitempty"`
	Rows        []bootstrap.SourceCandidate `json:"rows"`
}

func (a *app) issueSourcesCmd() *cobra.Command {
	var o issueOptions
	var key string
	cmd := &cobra.Command{
		Use: "sources", Short: "查找单台设备的固定报告、快照和采集批次",
		Long:    "仅查询本环境的离线证据。按问题查找时核验原观测，再标出可供逐项复验的较新配置。不会自动选择证据、发起采集或销项。",
		Example: fmt.Sprintf("  %[1]s issues sources --select SW01\n  %[1]s issues sources --from morning --finding-id 90f2f763698e --json", cliPrefix()),
		Args:    cobra.NoArgs,
		RunE:    func(cmd *cobra.Command, _ []string) error { return a.runIssueSources(cmd, o, key) },
	}
	f := cmd.Flags()
	f.StringVar(&o.from, "from", "", "问题所在的正式报告名称")
	f.StringVar(&o.id, "finding-id", "", "报告中的问题 ID 或唯一前缀")
	f.StringVar(&key, "device-key", "", "已知的单台设备键，可用于续页")
	f.IntVar(&o.limit, "limit", 20, "每页 1–100 份证据")
	f.IntVar(&o.offset, "offset", 0, "续页位置，使用返回的 next_offset")
	f.StringVar(&o.revision, "revision", "", "原目录版本，续页必需")
	cmd.MarkFlagsRequiredTogether("from", "finding-id")
	cmd.MarkFlagsMutuallyExclusive("from", "device-key")
	return cmd
}

func (a *app) sourceSelection(cmd *cobra.Command, o issueOptions, key string, h bootstrap.History) (string, error) {
	f := cmd.Flags()
	if a.snapshotID != "" || f.Changed("exclude") && !f.Changed("select") {
		return "", usageError("证据列表只接受单台设备或一个报告问题，请去掉 --snapshot 或单独的 --exclude")
	}
	if o.from != "" || f.Changed("device-key") {
		if f.Changed("select") {
			return "", usageError("已按问题或设备键定位，不能再用 --select")
		}
		if o.from != "" {
			if !validIssueID(o.id) {
				return "", usageError("请用 --finding-id 指定 12–64 位问题 ID")
			}
			return "", nil
		}
		if !evidence.Digest(key).Valid() {
			return "", usageError("--device-key 需要完整设备键")
		}
		return key, nil
	}
	if !f.Changed("select") {
		return "", usageError("请用 --select 指定单台设备，或同时指定 --from 和 --finding-id")
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return "", err
	}
	for _, d := range h.Members.All() {
		if !sel.Match(a.resolved.Classify(d)) {
			continue
		}
		if key != "" {
			return "", usageError("匹配了多台设备，请指定唯一资产 ID 或管理地址")
		}
		key = shiftDeviceKey(d)
	}
	if key == "" {
		return "", usageError("当前清单中找不到该设备，请核对环境和选择条件")
	}
	return key, nil
}

func (a *app) sourceOriginal(ctx context.Context, o issueOptions, h bootstrap.History, dir string, at time.Time, out *sourceList) (*report.Device, error) {
	// Page parameters apply to the evidence inventory, not the original report.
	o.offset, o.revision, o.id = 0, "", strings.ToLower(o.id)
	scan, err := a.issueArchive(ctx, o, device.Selector{})
	if err != nil {
		return nil, err
	}
	q := newIssueQuery("show", o, at, nil)
	selected, err := q.run(ctx, scan)
	if err != nil {
		return nil, err
	}
	if !selected.Formal || !selected.Rows[0].Open {
		return nil, usageError("复验需要本环境正式报告中的未结问题")
	}
	root, err := openArtifactRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	ref := reportRef{o.from, manifestRef(root, o.from)}
	digest, err := ref.verify(ctx, root)
	if !ref.digest.Valid() || err != nil || digest != selected.Digest {
		return nil, usageError("原报告内容发生变化，请重新查询")
	}
	out.ReportRef, out.DeviceKey, out.Finding = string(ref.digest), selected.Rows[0].Device, selected.Rows[0].Finding
	original := []report.Device{*q.selected}
	if err := h.RestoreTimes(ctx, original); err != nil {
		return nil, err
	}
	return &original[0], nil
}

func (a *app) runIssueSources(cmd *cobra.Command, o issueOptions, key string) error {
	if err := a.validateIssues(cmd, &o); err != nil {
		return err
	}
	a.read.Offline = true
	ctx, at := cmd.Context(), a.env.Now()
	sets, env, members, err := a.snapshotInventory(ctx)
	if err != nil {
		return err
	}
	if env == "" || members == nil {
		return usageError("请用 --environment 指定证据所属环境")
	}
	layout := a.runtimeEnv()
	dir := filepath.Join(layout.EnvironmentDir(env), "artifacts")
	if err := nboot.CheckManagedPath(layout.DataRoot(), dir); err != nil {
		return err
	}
	h := bootstrap.History{Environment: env, Members: members, Snapshots: sets, DatabaseRoot: layout.DatabaseTarget(env)}
	h, err = h.WithNaming(*a.resolved)
	if err != nil {
		return err
	}
	out := sourceList{Environment: env}
	out.DeviceKey, err = a.sourceSelection(cmd, o, key, h)
	if err != nil {
		return err
	}
	var original *report.Device
	if o.from != "" {
		original, err = a.sourceOriginal(ctx, o, h, dir, at, &out)
		if err != nil {
			return err
		}
	}
	out.Rows, err = DiscoverSources(ctx, dir, h, out.DeviceKey, at)
	if err != nil {
		return runError(err)
	}
	if original != nil {
		if !slices.ContainsFunc(out.Rows, func(r bootstrap.SourceCandidate) bool { return r.ReportRef == out.ReportRef }) {
			return usageError("原报告已变化，请重新查询")
		}
		if err := VerifyReportRef(ctx, dir, o.from, out.ReportRef); err != nil {
			return runError(err)
		}
		out.Reason = h.FilterRecheckSources(out.Rows, *original, at)
	}
	if err := out.page(o); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := out.write(cmd, a.json, o); err != nil {
		return runError(err)
	}
	if out.Partial {
		return errIncomplete
	}
	return nil
}

func (r *sourceList) page(o issueOptions) error {
	r.Total = len(r.Rows)
	for _, row := range r.Rows {
		if row.Eligible {
			r.Eligible++
		}
		if row.Status == "gap" {
			r.Partial = true
		}
	}
	if r.Reason == "" {
		switch {
		case r.Total == 0:
			r.Reason = "no_sources"
		case r.Finding != "" && r.Eligible == 0:
			r.Reason = "new_observation_required"
		}
	}
	r.Partial = r.Partial || r.Reason != ""
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	r.Revision = evidence.NewHasher("baseline/issues/sources/v1").String("inventory", string(raw)).Sum()
	if o.revision != "" && o.revision != string(r.Revision) {
		return usageError("证据或范围已变化，请从第一页重新查询")
	}
	if o.offset > r.Total {
		return usageError("--offset 超过当前证据总数")
	}
	r.Offset = o.offset
	end := min(r.Total, r.Offset+o.limit)
	if end < r.Total {
		r.Next = end
	}
	r.Rows = r.Rows[r.Offset:end]
	return nil
}

func sourceExplanation(code string) string {
	switch code {
	case "report_only":
		return "正式报告，仅用于定位问题"
	case "scope_changed":
		return "清单或策略范围变化，请人工核对"
	case "original_unverified":
		return "原观测无法核验，请检查原快照或采集批次"
	case "same_snapshot", "same_collection":
		return "与原问题使用同一份证据"
	case "not_newer":
		return "观测时间不晚于原证据"
	case "new_observation_required":
		return "缺少较新的独立观测，请由授权人员补充这台设备的证据"
	case "no_sources":
		return "没有可访问的固定证据，请核对环境或导入配置快照"
	case "":
		return "可供复验"
	default:
		return issues.ClosureReason(code)
	}
}

func (r *sourceList) write(cmd *cobra.Command, jsonMode bool, o issueOptions) error {
	if jsonMode {
		return r.writeJSON(cmd, o)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "固定证据  环境 %s　设备键 %s　共 %d 份，可供复验 %d 份\n", sanitize(r.Environment), r.DeviceKey, r.Total, r.Eligible)
	if r.Reason != "" {
		fmt.Fprintln(&out, sourceExplanation(r.Reason))
	}
	nav := issueSettings(o.nav(cmd), r.Environment)
	if r.Finding != "" {
		nav = append(nav, "--from", o.from)
	}
	for _, row := range r.Rows {
		label := map[string]string{"configuration": "配置快照", "runtime": "运行快照", "collection": "配置采集", "report": "报告生成"}[row.Kind]
		fmt.Fprintf(&out, "%s　%s　%s　%s\n", label, showTime(sourceTime(row)), sourceID(row), sourceExplanation(row.Reason))
		if !row.Eligible || r.Finding == "" {
			continue
		}
		flag := "--snapshot"
		if row.CollectionID != "" {
			flag = "--collection-id"
		}
		args := append([]string{r.Finding, flag, sourceID(row)}, nav...)
		fmt.Fprintln(&out, "  复验  "+issueCommand("recheck", args...))
	}
	if r.Next > 0 {
		if r.Finding != "" {
			nav = append(nav, "--finding-id", r.Finding)
		} else {
			nav = append(nav, "--device-key", r.DeviceKey)
		}
		nav = append(nav, "--limit", strconv.Itoa(o.limit), "--offset", strconv.Itoa(r.Next), "--revision", string(r.Revision))
		fmt.Fprintln(&out, "下一页  "+issueCommand("sources", nav...))
	}
	_, err := io.WriteString(cmd.OutOrStdout(), out.String())
	return err
}

func (r *sourceList) writeJSON(cmd *cobra.Command, o issueOptions) error {
	status := "ok"
	warnings := []term.Issue{}
	if r.Partial {
		status = "partial"
		if r.Reason != "" {
			warnings = append(warnings, term.Issue{Code: r.Reason})
		}
	}
	actions := []map[string]any{}
	if r.Next > 0 {
		args := map[string]any{"limit": o.limit, "offset": r.Next, "revision": r.Revision}
		actions = append(actions, map[string]any{"operation": "baseline.issues.sources", "reuse_source": true, "arguments": args})
	}
	for _, row := range r.Rows {
		if !row.Eligible || r.Finding == "" {
			continue
		}
		args := map[string]any{"finding_id": r.Finding}
		if row.CollectionID != "" {
			args["collection_id"] = row.CollectionID
		} else {
			args["snapshot"] = row.SnapshotID
		}
		actions = append(actions, map[string]any{"operation": "baseline.issues.recheck", "reuse_source": true, "arguments": args})
	}
	doc := term.OperationDocument("baseline.issues.sources", term.RequestID(cmd.Context()), map[string]any{
		"schema": "baseline.issues.sources.v1", "status": status, "result": r,
		"evidence": []string{}, "issues": warnings, "next_actions": actions,
	})
	return term.WriteOutcome(cmd.OutOrStdout(), doc)
}
