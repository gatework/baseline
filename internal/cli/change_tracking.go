package cli

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
)

type changeTracking struct {
	Registrations  int             `json:"registrations"`
	Pending        int             `json:"pending"`
	Complete       int             `json:"complete"`
	ManualAccepted int             `json:"manual_accepted"`
	PendingDevices int             `json:"pending_devices"`
	PendingRows    int             `json:"pending_rows"`
	Partial        bool            `json:"partial"`
	TotalGroups    int             `json:"total_groups"`
	Groups         []trackingGroup `json:"groups"`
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
	if page != nil {
		filter.ticket = page.ticket
	}
	for _, d := range ds {
		filter.selected[d.ID] = d
	}
	t := newTracking(environment, a.localStandards(), page)
	partial := a.walkProgress(ctx, filter, t.add)
	return t.summary(partial)
}

type trackedRegistration struct {
	id     string
	manual bool
}

type trackingMembers struct {
	ids     map[string]bool
	example string
}

type trackingProjection struct {
	environment string
	local       bool
	page        *pendingPage
	pending     map[trackedRegistration]bool
	devices     map[string]bool
	rows        int
	groups      map[trackingGroup]*trackingMembers
}

func newTracking(environment string, local bool, page *pendingPage) *trackingProjection {
	return &trackingProjection{
		environment: environment, local: local, page: page,
		pending: map[trackedRegistration]bool{}, devices: map[string]bool{}, groups: map[trackingGroup]*trackingMembers{},
	}
}

func closedProgress(reason string) bool {
	return reason == "verified" || reason == "manual_accepted"
}

// Filter once for the overview and the pending detail. A single registration
// can cover several devices. Any pending member keeps that registration open.
func (t *trackingProjection) add(d device.Device, v manualProgress) {
	date := v.RegisteredAt.UTC().Format(time.DateOnly)
	if v.RegisteredAt.IsZero() {
		date = "unknown"
	}
	if p := t.page; p != nil && (date < p.Since || p.Until != "" && date > p.Until || p.Reason != "" && p.Reason != v.Reason) {
		return
	}
	id := trackedRegistration{v.Registration, v.Manual}
	pending := !closedProgress(v.Reason)
	t.pending[id] = t.pending[id] || pending
	deviceKey := cache.DeviceKey(d, d.Labels["view"])
	if pending {
		t.devices[deviceKey] = true
		t.rows++
		if t.page != nil {
			t.page.add(deviceKey, d.Name, date, v)
		}
	}
	site := issues.DeviceGroup("site", !t.local, t.environment, "", &report.Device{Device: d})
	key := trackingGroup{Site: site, Date: date, Reason: v.Reason, Next: v.Next}
	g := t.groups[key]
	if g == nil {
		g = &trackingMembers{ids: map[string]bool{}}
		t.groups[key] = g
	}
	g.ids[deviceKey] = true
	if t.local {
		g.example = cmp.Or(g.example, v.Registration)
	}
}

func (t *trackingProjection) summary(partial bool) *changeTracking {
	if !partial && len(t.pending) == 0 && t.page == nil {
		return nil
	}
	s := &changeTracking{Registrations: len(t.pending), Partial: partial, TotalGroups: len(t.groups),
		Groups: []trackingGroup{}, PendingRows: t.rows, PendingDevices: len(t.devices)}
	for id, pending := range t.pending {
		switch {
		case pending:
			s.Pending++
		case id.manual:
			s.ManualAccepted++
		default:
			s.Complete++
		}
	}
	if t.page != nil {
		t.page.DistinctDevices, t.page.DistinctRegistrations = s.PendingDevices, s.Pending
		t.page.finish(t.local, s.Partial)
	}
	keys := slices.SortedFunc(maps.Keys(t.groups), compareTracking)
	for _, key := range keys[:min(20, len(keys))] {
		g := t.groups[key]
		key.Devices, key.Registration = len(g.ids), g.example
		s.Groups = append(s.Groups, key)
	}
	return s
}

func compareTracking(a, b trackingGroup) int {
	if closedProgress(a.Reason) != closedProgress(b.Reason) {
		if closedProgress(a.Reason) {
			return 1
		}
		return -1
	}
	return cmp.Or(cmp.Compare(a.Date, b.Date), cmp.Compare(a.Site, b.Site), cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.Next, b.Next))
}

var progressLabels = map[string]string{
	"verified":                "适用项目已复验",
	"manual_pending":          textFieldPending,
	"manual_accepted":         textFieldAccepted,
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

func (s *changeTracking) render(out io.Writer, environment string) {
	if s == nil {
		return
	}
	fmt.Fprintf(out, textTrackingSummary, s.Registrations, s.Complete, s.ManualAccepted)
	fmt.Fprintf(out, textTrackingPending, s.PendingDevices, s.Pending, s.PendingRows)
	if s.Partial {
		fmt.Fprintln(out, "验收历史读取不完整，请按原登记号核对。")
	}
	for _, g := range s.Groups {
		fmt.Fprintf(out, "  %s  %s  %d 台  %s\n", term.SingleLine(g.Site), g.Date, g.Devices, progressLabels[g.Reason])
		if g.Registration != "" {
			fmt.Fprintf(out, textTrackingExample, showChangeCommand(environment, g.Registration))
		}
	}
	if s.TotalGroups > len(s.Groups) {
		fmt.Fprintf(out, "已显示 %d / %d 组，请用 --select 缩小范围。\n", len(s.Groups), s.TotalGroups)
	}
}
