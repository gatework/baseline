package cli

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
)

type changeTracking struct {
	Registrations int             `json:"registrations"`
	Pending       int             `json:"pending"`
	Complete      int             `json:"complete"`
	Partial       bool            `json:"partial"`
	TotalGroups   int             `json:"total_groups"`
	Groups        []trackingGroup `json:"groups"`
}

type trackingGroup struct {
	Site         string `json:"site"`
	Date         string `json:"date"`
	Reason       string `json:"reason"`
	Next         string `json:"next_step"`
	Devices      int    `json:"devices"`
	Registration string `json:"example_registration_id,omitempty"`
}

func (a *app) trackChanges(ctx context.Context, environment string, ds []device.Device, at time.Time, page *pendingPage) *changeTracking {
	filter := progressFilter{env: environment, at: at, selected: make(map[string]device.Device, len(ds))}
	for _, d := range ds {
		filter.selected[d.ID] = d
	}
	pending := map[string]bool{}
	type members struct {
		ids     map[string]bool
		example string
	}
	groups := map[trackingGroup]*members{}
	opaque := !a.localStandards()
	partial := a.walkProgress(ctx, filter, func(d device.Device, v manualProgress) {
		page.add(d, v, !opaque)
		pending[v.Registration] = pending[v.Registration] || v.Reason != "verified"
		site := issues.DeviceGroup("site", opaque, environment, "", &report.Device{Device: d})
		key := trackingGroup{Site: site, Date: v.RegisteredAt.UTC().Format(time.DateOnly), Reason: v.Reason, Next: v.Next}
		if v.RegisteredAt.IsZero() {
			key.Date = "unknown"
		}
		g := groups[key]
		if g == nil {
			g = &members{ids: map[string]bool{}}
			groups[key] = g
		}
		g.ids[d.ID] = true
		if !opaque {
			g.example = cmp.Or(g.example, v.Registration)
		}
	})
	if !partial && len(pending) == 0 {
		return nil
	}
	s := &changeTracking{Registrations: len(pending), Partial: partial, TotalGroups: len(groups), Groups: []trackingGroup{}}
	for _, p := range pending {
		if p {
			s.Pending++
		} else {
			s.Complete++
		}
	}
	keys := slices.SortedFunc(maps.Keys(groups), compareTracking)
	for _, key := range keys[:min(20, len(keys))] {
		g := groups[key]
		key.Devices, key.Registration = len(g.ids), g.example
		s.Groups = append(s.Groups, key)
	}
	return s
}

func compareTracking(a, b trackingGroup) int {
	if (a.Reason == "verified") != (b.Reason == "verified") {
		if a.Reason == "verified" {
			return 1
		}
		return -1
	}
	return cmp.Or(cmp.Compare(a.Date, b.Date), cmp.Compare(a.Site, b.Site), cmp.Compare(a.Reason, b.Reason))
}

var progressLabels = map[string]string{
	"verified":                "适用项目已复验",
	"receipt_unverified":      "回执待核对",
	"policy_changed":          "正式标准已变化，请重新审阅",
	"inventory_changed":       "设备身份或站点有变化，请重新审阅",
	"awaiting_verification":   "待人工实施并获准后复验",
	"configuration_pending":   "配置需复核",
	"runtime_pending":         "待独立核对时钟同步与来源",
	"business_pending":        "业务探测待核实",
	"persistence_pending":     "启动配置持久化待核实",
	"verification_incomplete": "复验尚未完整",
}

func (s *changeTracking) render(out io.Writer) {
	if s == nil {
		return
	}
	fmt.Fprintf(out, "人工整改登记 %d，待验 %d，已完成 %d（按登记日期 UTC）\n", s.Registrations, s.Pending, s.Complete)
	if s.Partial {
		fmt.Fprintln(out, "验收历史读取不完整，请按原登记号核对。")
	}
	for _, g := range s.Groups {
		fmt.Fprintf(out, "  %s  %s  %d 台  %s\n", term.SingleLine(g.Site), g.Date, g.Devices, progressLabels[g.Reason])
		if g.Registration != "" {
			fmt.Fprintf(out, "    查看一条  %s change --show %s\n", cliPrefix(), g.Registration)
		}
	}
	if s.TotalGroups > len(s.Groups) {
		fmt.Fprintf(out, "已显示 %d / %d 组，请用 --select 缩小范围。\n", len(s.Groups), s.TotalGroups)
	}
}
