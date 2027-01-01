package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/report"
)

// Keep the overview bounded. A linked client needs neither a configuration
// nor a list of inventory labels to decide which question to ask next.
type managementStatus struct {
	Pending     *pendingPage    `json:"pending_changes,omitempty"`
	Assessment  string          `json:"assessment_ref"`
	OpenObjects int             `json:"open_objects"`
	Detail      *statusPage     `json:"detail,omitempty"`
	Tracking    *changeTracking `json:"tracking,omitempty"`
	Environment string          `json:"environment"`
	Standard    evidence.Digest `json:"standard_sha256"`
	Snapshot    string          `json:"snapshot_id,omitempty"`
	Oldest      time.Time       `json:"oldest,omitzero"`
	Newest      time.Time       `json:"newest,omitzero"`
	Selected    int             `json:"selected"`
	Available   int             `json:"available"`
	Stale       int             `json:"stale"`
	Reference   int             `json:"reference_only"`
	Partial     bool            `json:"partial"`
	Summary     report.Summary  `json:"summary"`
	Expired     int             `json:"expired_waivers"`
	Expiring    int             `json:"expiring_waivers"`
	Priority    []priorityItem  `json:"priority"`
}

type priorityItem struct {
	Ref      string `json:"group_ref"`
	Objects  int    `json:"objects"`
	Check    string `json:"check"`
	Severity string `json:"severity"`
	Devices  int    `json:"devices"`
	Findings int    `json:"findings"`
}

func (s *managementStatus) ResultStatus() string {
	return term.AssessmentStatus(s.Partial, s.Summary.OpenFindings > 0, false)
}

func (a *app) statusCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "status", Short: shortStatus, Args: cobra.NoArgs, RunE: a.showStatus}
	// The linked flag description is part of the reviewed operator schema.
	pendingHelp := flagPendingOperator
	if a.localStandards() {
		pendingHelp = flagPendingList
		cmd.Flags().String("ticket", "", flagPendingTicket)
		cmd.Example = fmt.Sprintf("  %[1]s status --pending\n  %[1]s status --pending --ticket CHG-23\n  %[1]s status --pending --select site=LAB1 --reason manual_pending", cliPrefix())
	}
	cmd.Flags().Bool("pending", false, pendingHelp)
	cmd.Flags().String("since", "", "待验登记开始日，UTC YYYY-MM-DD，含当日")
	cmd.Flags().String("until", "", "待验登记结束日，UTC YYYY-MM-DD，含当日")
	cmd.Flags().String("reason", "", flagPendingReason+strings.Join(PendingReasons(), "、")+"）")
	cmd.Flags().String("group-ref", "", flagStatusGroup)
	cmd.Flags().Int("offset", 0, flagStatusOffset)
	cmd.Flags().Int("limit", 20, flagStatusLimit)
	return cmd
}

func (a *app) showStatus(cmd *cobra.Command, _ []string) error {
	if a.read.Live || a.policy != "" || a.envFile != "" || a.noSettings || a.config != "" {
		return usageError("status 只使用正式策略和离线证据，候选策略请用 check --impact")
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	var page *pendingPage
	f := cmd.Flags()
	if pending, _ := f.GetBool("pending"); pending {
		page = new(pendingPage)
		if err := page.parse(cmd); err != nil {
			return err
		}
	} else if f.Changed("ticket") || f.Changed("since") || f.Changed("until") || f.Changed("reason") {
		return usageError(textPendingFilterRequired)
	}
	r, err := a.runCheck(cmd, checkOptions{}, sel, nil)
	if err != nil {
		return err
	}
	r.Summary = r.Report.Summary()
	s, err := a.managementOverview(cmd, r, page)
	if err != nil {
		return err
	}
	if a.json {
		if err := writeResult(cmd, &s); err != nil {
			return err
		}
	} else if s.Pending != nil {
		s.renderPending(cmd, r.partial() || s.Stale > 0)
	} else {
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, textStandardStatus, term.SingleLine(cmp.Or(s.Environment, "本地")), s.Standard, cmp.Or(s.Snapshot, "当前备份"))
		if !s.Newest.IsZero() {
			fmt.Fprintf(out, textStatusDates, s.Oldest.Local().Format(time.DateTime), s.Newest.Local().Format(time.DateTime), s.Stale, s.Reference)
		}
		fmt.Fprintf(out, textStatusWaivers, s.Expired, s.Expiring)
		s.renderSummary(out)
		s.Tracking.render(out, s.Environment)
		if s.Tracking != nil && s.Tracking.Pending > 0 {
			fmt.Fprintf(out, textPendingOpen, s.statusCommand(cmd, "--pending"))
		}
		if err := renderOverview(cmd.Context(), out, r.Report, checkOptions{nav: issueScopeArgs(cmd, checkOptions{})}); err != nil {
			return runError(err)
		}
	}
	switch s.ResultStatus() {
	case "partial":
		return errIncomplete
	case "findings":
		return errFindings
	}
	return nil
}

func (a *app) managementOverview(cmd *cobra.Command, r checkResult, page *pendingPage) (managementStatus, error) {
	s := managementStatus{Environment: r.Environment, Standard: r.StandardDigest, Snapshot: cmp.Or(a.snapshotID, a.resolved.Snapshot),
		Oldest: r.Evidence.Oldest, Newest: r.Evidence.Newest, Selected: r.Source.Selected, Available: r.Source.Available,
		Partial: r.partial(), Summary: r.Summary, Priority: []priorityItem{}}
	ds := make([]device.Device, 0, len(r.Devices))
	for _, d := range r.Devices {
		ds = append(ds, d.Device)
		if d.Source.Stale {
			s.Stale++
		}
		if d.Error == "" && !d.Source.VerifiedForClosureAt(r.GeneratedAt) {
			s.Reference++
		}
	}
	s.Pending = page
	s.Tracking = a.trackChanges(cmd.Context(), s.Environment, ds, r.GeneratedAt, s.Pending)
	s.Partial = s.Partial || s.Stale > 0 || (s.Tracking != nil && s.Tracking.Partial)
	pol, err := a.resolved.CompiledPolicy(cmd.Context())
	if err != nil {
		return s, err
	}
	for _, row := range pol.ReviewWaivers(ds, r.GeneratedAt, 7) {
		if row.ScopeDevices == 0 {
			continue
		}
		switch row.State {
		case "expired":
			s.Expired++
		case "expiring":
			s.Expiring++
		}
	}
	if s.Snapshot == "" {
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return s, err
		}
		s.Snapshot = a.statusSnapshot(cmd.Context(), r, sel)
	}
	err = s.bindPriorities(cmd, r)
	return s, err
}

type waiverList struct {
	Environment string          `json:"environment"`
	Standard    evidence.Digest `json:"standard_sha256"`
	Devices     int             `json:"devices"`
	Days        int             `json:"days"`
	Total       int             `json:"total"`
	Next        int             `json:"next_offset,omitempty"`
	Rows        []waiverItem    `json:"waivers"`
}

type waiverItem struct {
	Subject      string `json:"subject,omitempty"`
	Scope        string `json:"scope,omitempty"`
	Checks       string `json:"checks,omitempty"`
	Number       int    `json:"number"`
	Expires      string `json:"expires"`
	State        string `json:"state"`
	ScopeDevices int    `json:"scope_devices"`
	ID           string `json:"id,omitempty"`
	Owner        string `json:"owner,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

type waiverOptions struct {
	state               string
	days, offset, limit int
}

func (a *app) waiversCmd() *cobra.Command {
	var o waiverOptions
	cmd := &cobra.Command{Use: "waivers", Short: shortWaivers, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return a.listWaivers(cmd, o) }}
	f := cmd.Flags()
	f.StringVar(&o.state, "state", "all", "筛选豁免状态（all、active、expiring、expired、unmatched）")
	f.IntVar(&o.days, "days", 7, "即将到期的天数（0–365，含今天）")
	f.IntVar(&o.offset, "offset", 0, "跳过的条数")
	f.IntVar(&o.limit, "limit", 50, "每页条数（1–100）")
	return cmd
}

func (a *app) listWaivers(cmd *cobra.Command, o waiverOptions) error {
	if a.read.Live || a.policy != "" || a.envFile != "" || a.snapshotID != "" || a.noSettings || a.config != "" {
		return usageError("waivers 按当前清单与正式标准查询，请去掉联机、快照、试算、--no-settings 和 --settings 选项")
	}
	if o.days < 0 || o.days > 365 || o.offset < 0 || o.limit < 1 || o.limit > 100 || !slices.Contains([]string{"all", "active", "expiring", "expired", "unmatched"}, o.state) {
		return usageError("请核对日期范围、豁免状态和分页参数")
	}
	ctx := cmd.Context()
	filter, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	cfg, err := a.inspectionSettings(ctx)
	if err != nil {
		return err
	}
	env, ds, err := a.standardInventory(ctx, filter)
	if err != nil {
		return err
	}
	pol, err := cfg.CompiledPolicy(ctx)
	if err != nil {
		return err
	}
	doc := waiverList{Environment: env, Standard: pol.Digest(), Days: o.days, Devices: len(ds), Rows: []waiverItem{}}
	scoped := cmd.Flags().Changed("select") || cmd.Flags().Changed("exclude")
	for i, w := range pol.ReviewWaivers(ds, a.env.Now(), o.days) {
		if scoped && w.ScopeDevices == 0 || o.state != "all" && w.State != o.state {
			continue
		}
		doc.Total++
		if doc.Total <= o.offset || len(doc.Rows) >= o.limit {
			continue
		}
		row := waiverItem{Number: i + 1, Expires: w.Expires, State: w.State, ScopeDevices: w.ScopeDevices}
		if a.localStandards() {
			row.ID, row.Owner, row.Reason = w.ID, w.Owner, w.Reason
			row.Scope, row.Checks, row.Subject = w.Scope, w.Checks, w.Subject
		}
		doc.Rows = append(doc.Rows, row)
	}
	if o.offset > doc.Total {
		return usageError("分页起点超出豁免数量")
	}
	if end := o.offset + len(doc.Rows); end < doc.Total {
		doc.Next = end
	}
	if a.json {
		return writeResult(cmd, doc)
	}
	return doc.render(cmd)
}

func (doc waiverList) render(cmd *cobra.Command) error {
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, textWaivers, term.SingleLine(doc.Environment), doc.Devices, doc.Total)
	labels := map[string]string{"active": "有效", "expiring": "即将到期", "expired": "已到期", "unmatched": "未命中当前清单"}
	for _, w := range doc.Rows {
		fmt.Fprintf(out, "#%d  %s  %s  %s  %d 台  %s  %s\n", w.Number, term.SingleLine(w.ID), labels[w.State], w.Expires, w.ScopeDevices, term.SingleLine(w.Owner), term.SingleLine(w.Reason))
		if w.Checks != "" {
			fmt.Fprintf(out, "    %s  %s  对象 %s\n", term.SingleLine(cmp.Or(w.Scope, "全部设备")), term.SingleLine(w.Checks), term.SingleLine(cmp.Or(w.Subject, "全部对象")))
		}
	}
	if doc.Next > 0 {
		fmt.Fprintf(out, "下一页  --offset %d\n", doc.Next)
	}
	return nil
}
