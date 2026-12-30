package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"
)

// A partial assessment can be stored intact. Catalog integrity only describes
// the ability to read and validate the report, not its findings or freshness.
type catalogEntry struct {
	Name      string          `json:"name"`
	Integrity string          `json:"integrity"`
	Reason    string          `json:"reason_code,omitempty"`
	Generated time.Time       `json:"generated_at,omitzero"`
	Digest    evidence.Digest `json:"report_sha256,omitempty"`
	Manifest  evidence.Digest `json:"manifest_sha256,omitempty"`
	Scope     evidence.Digest `json:"scope_sha256,omitempty"`
	Summary   *catalogSummary `json:"summary,omitempty"`
}

type catalogSummary struct {
	Devices    int  `json:"devices"`
	Checks     int  `json:"checks"`
	Open       int  `json:"open"`
	Waived     int  `json:"waived"`
	Gaps       int  `json:"gaps"`
	Unverified int  `json:"identity_unverified"`
	Partial    bool `json:"partial"`
}

type reportCatalog struct {
	Environment string          `json:"environment"`
	Revision    evidence.Digest `json:"revision"`
	Offset      int             `json:"offset"`
	Total       int             `json:"total"`
	Next        int             `json:"next_offset,omitempty"`
	Invalid     int             `json:"invalid"`
	Partial     bool            `json:"partial"`
	Rows        []catalogEntry  `json:"rows"`
}

func (a *app) issueReportsCmd() *cobra.Command {
	var o issueOptions
	cmd := &cobra.Command{
		Use: "reports", Short: "按生成时间列出当前环境中命名保存的正式报告",
		Long:    "离线核对 check --save 报告。范围摘要覆盖设备及生效策略，完整性仅指报告文件，不能代替逐设备复验。",
		Example: "  " + cliPrefix() + " issues reports --limit 20 --json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runIssueReports(cmd, o)
		},
	}
	flags := cmd.Flags()
	flags.IntVar(&o.limit, "limit", 20, "每页 1–100 份报告")
	flags.IntVar(&o.offset, "offset", 0, "续页位置，使用返回的 next_offset")
	flags.StringVar(&o.revision, "revision", "", "原报告目录版本，续页必需")
	return cmd
}

func (a *app) runIssueReports(cmd *cobra.Command, o issueOptions) error {
	if err := a.validateIssues(cmd, &o); err != nil {
		return err
	}

	for _, key := range []string{"select", "exclude", "snapshot"} {
		if cmd.Flags().Changed(key) {
			return usageError("报告目录不接受 --%s，请在查看报告时筛选", key)
		}
	}
	a.read.Offline = true
	ctx := cmd.Context()
	_, env, members, err := a.snapshotInventory(ctx)
	if err != nil {
		return err
	}
	if env == "" || members == nil {
		return usageError("请用 --environment 指定报告所属环境")
	}
	catalog := reportCatalog{Environment: env, Rows: []catalogEntry{}}
	if err := catalog.scan(ctx, a.runtimeEnv(), members, a.env.Now()); err != nil {
		return runError(err)
	}
	if err := catalog.page(o); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := catalog.write(cmd, a.json, o); err != nil {
		return runError(err)
	}
	if catalog.Partial {
		return errIncomplete
	}
	return nil
}

func (c *reportCatalog) scan(ctx context.Context, layout nboot.Env, members *device.Inventory, at time.Time) error {
	base := layout.EnvironmentDir(c.Environment)
	if base == "" {
		return errors.New("报告环境无效")
	}
	dir := filepath.Join(base, "artifacts")
	if err := nboot.CheckManagedPath(layout.DataRoot(), dir); err != nil {
		return err
	}
	return c.scanDirectory(ctx, dir, members, at)
}

func (c *reportCatalog) scanDirectory(ctx context.Context, dir string, members *device.Inventory, at time.Time) error {
	root, err := openArtifactRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	for {
		entries, err := f.ReadDir(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !entry.IsDir() || !validReportName(entry.Name()) {
				continue
			}
			row, ok := inspectCatalogEntry(ctx, root, entry.Name(), c.Environment, members, at)
			if !ok {
				continue
			}
			if row.Integrity != "verified" {
				c.Invalid++
			}
			c.Rows = append(c.Rows, row)
		}
		if errors.Is(err, io.EOF) {
			return ctx.Err()
		}
	}
}

func (c *reportCatalog) page(o issueOptions) error {
	slices.SortFunc(c.Rows, func(a, b catalogEntry) int {
		return cmp.Or(b.Generated.Compare(a.Generated), cmp.Compare(a.Name, b.Name))
	})
	c.Total, c.Offset, c.Partial = len(c.Rows), o.offset, c.Invalid > 0
	// Bind every page to all ordered summaries, including damage and changes
	// to inventory bindings. Filesystem timestamps are not evidence.
	raw, err := json.Marshal(c.Rows)
	if err != nil {
		return err
	}
	c.Revision = evidence.NewHasher("baseline/issues/reports/v1").String("environment", c.Environment).String("rows", string(raw)).Sum()
	if o.revision != "" && o.revision != string(c.Revision) {
		return usageError("报告目录已变化，请从第一页重新查询")
	}
	if c.Offset > c.Total {
		return usageError("--offset 超过报告总数")
	}
	end := min(c.Total, c.Offset+o.limit)
	if end < c.Total {
		c.Next = end
	}
	c.Rows = c.Rows[c.Offset:end]
	return nil
}

func (c *reportCatalog) write(cmd *cobra.Command, machine bool, o issueOptions) error {
	if machine {
		status := "ok"
		warnings := []term.Issue{}
		if c.Partial {
			status = "partial"
			warnings = append(warnings, term.Issue{Code: "invalid_reports", Field: "report"})
		}
		next := []map[string]any{}
		if c.Next > 0 {
			next = append(next, map[string]any{"operation": "baseline.issues.reports", "arguments": map[string]any{
				"environment": c.Environment, "offset": c.Next, "revision": c.Revision, "limit": o.limit,
			}})
		}
		doc := term.OperationDocument("baseline.issues.reports", term.RequestID(cmd.Context()), map[string]any{
			"schema": "baseline.issues.reports.v1", "status": status, "result": c, "evidence": []string{}, "issues": warnings, "next_actions": next,
		})
		return term.WriteOutcome(cmd.OutOrStdout(), doc)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "命名报告  环境 %s　共 %d 份　无法核验 %d 份\n", sanitize(c.Environment), c.Total, c.Invalid)
	for _, row := range c.Rows {
		if row.Summary == nil {
			fmt.Fprintf(&out, "%s　报告损坏或无法读取，请核对原始清单与分片\n", row.Name)
			continue
		}
		s := row.Summary
		integrity := "分片完整"
		if s.Partial {
			integrity += "，巡检不完整"
		}
		fmt.Fprintf(&out, "%s　%s　%s　范围 %s\n", row.Name, showTime(row.Generated), integrity, row.Scope.Short())
		fmt.Fprintf(&out, "  %d 台　%d 项检查　未结 %d　已豁免 %d　证据缺口 %d　身份待核 %d 台\n", s.Devices, s.Checks, s.Open, s.Waived, s.Gaps, s.Unverified)
	}
	args := issueSettings(o.nav(cmd), c.Environment)
	if c.Total == 0 {
		fmt.Fprintln(&out, "尚无命名报告。可用 "+cliPrefix()+" "+term.ShellCommand(append([]string{"check", "--offline", "--save", "morning"}, args...)))
	}
	if c.Total-c.Invalid >= 2 {
		fmt.Fprintln(&out, "选择两份报告进行交接，替换 BEFORE 和 AFTER  "+issueCommand("handoff", append([]string{"--before", "BEFORE", "--after", "AFTER"}, args...)...))
	}
	if c.Next > 0 {
		args = append(args, "--limit", strconv.Itoa(o.limit), "--offset", strconv.Itoa(c.Next), "--revision", string(c.Revision))
		fmt.Fprintln(&out, "下一页  "+issueCommand("reports", args...))
	}
	_, err := io.WriteString(cmd.OutOrStdout(), out.String())
	return err
}
