package cli

import (
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"
)

type pendingPage struct {
	Since  string          `json:"since,omitempty"`
	Until  string          `json:"until,omitempty"`
	Ref    string          `json:"group_ref"`
	Total  int             `json:"total"`
	Offset int             `json:"offset"`
	Next   int             `json:"next_offset,omitempty"`
	Rows   []pendingDevice `json:"rows"`
	limit  int
}

type pendingDevice struct {
	Device       string `json:"device_key"`
	Date         string `json:"registered_date_utc"`
	Reason       string `json:"reason_code"`
	Next         string `json:"next_step"`
	Name         string `json:"name,omitempty"`
	Registration string `json:"registration_id,omitempty"`
}

func (s *managementStatus) pendingOptions(cmd *cobra.Command) error {
	f := cmd.Flags()
	pending, _ := f.GetBool("pending")
	if !pending {
		if f.Changed("since") || f.Changed("until") {
			return usageError("按登记日期筛选请加 --pending")
		}
		return nil
	}
	p := &pendingPage{Rows: []pendingDevice{}}
	p.Since, _ = f.GetString("since")
	p.Until, _ = f.GetString("until")
	p.Offset, _ = f.GetInt("offset")
	p.limit, _ = f.GetInt("limit")
	for _, key := range []string{"since", "until"} {
		v, _ := f.GetString(key)
		if _, err := time.Parse(time.DateOnly, v); f.Changed(key) && err != nil {
			return usageError("--%s 需要 YYYY-MM-DD 格式的 UTC 登记日期", key)
		}
	}
	if p.Until != "" && p.Since > p.Until || p.Offset < 0 || p.limit < 1 || p.limit > 100 || p.Offset != 0 && !f.Changed("group-ref") {
		return usageError("请核对登记日期先后、每页 1–100 条和续页所需的 --group-ref")
	}
	s.Pending = p
	return nil
}

// Keep at most one page in memory. The digest covers all matching rows,
// including those not displayed. Registration IDs stay on the local CLI.
func (p *pendingPage) add(d device.Device, v manualProgress, local bool) {
	if p == nil || v.Reason == "verified" {
		return
	}
	date := v.RegisteredAt.UTC().Format(time.DateOnly)
	if date < p.Since || p.Until != "" && date > p.Until {
		return
	}
	key := cache.DeviceKey(d, d.Labels["view"])
	p.Ref = string(evidence.NewHasher("baseline/pending-row/v1").String("previous", p.Ref).String("device", key).String("registration", v.Registration).String("date", date).String("reason", v.Reason).String("action", v.Next).Sum())
	if p.Total >= p.Offset && len(p.Rows) < p.limit {
		row := pendingDevice{Device: key, Date: date, Reason: v.Reason, Next: v.Next}
		if local {
			row.Name, row.Registration = d.Name, v.Registration
		}
		p.Rows = append(p.Rows, row)
	}
	p.Total++
}

func (p *pendingPage) bind(cmd *cobra.Command, assessment string) error {
	p.Ref = string(evidence.NewHasher("baseline/pending/v1").String("assessment", assessment).String("since", p.Since).String("until", p.Until).String("rows", p.Ref).Sum())
	f := cmd.Flags()
	ref, _ := f.GetString("group-ref")
	if f.Changed("group-ref") && ref != p.Ref || p.Offset > 0 && p.Offset >= p.Total {
		return usageError("待验登记、证据或范围已变化，请重新查看待验设备")
	}
	if end := p.Offset + len(p.Rows); end < p.Total {
		p.Next = end
	}
	return nil
}

func (p *pendingPage) render(out io.Writer) {
	fmt.Fprintf(out, "待验明细 %d 条（每台设备按各次登记分别列出，UTC）\n", p.Total)
	for _, r := range p.Rows {
		fmt.Fprintf(out, "%s  %s  %s  %s\n", r.Date, term.SingleLine(r.Name), progressLabels[r.Reason], r.Registration)
	}
	if p.Next > 0 {
		fmt.Fprintf(out, "保留本次查询参数，下一页加 --group-ref %s --offset %d\n", p.Ref, p.Next)
	}
}
