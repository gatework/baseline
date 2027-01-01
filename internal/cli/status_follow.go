package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/snapshot"
)

type statusPage struct {
	Group  string        `json:"group_ref"`
	Total  int           `json:"total"`
	Offset int           `json:"offset"`
	Next   int           `json:"next_offset,omitempty"`
	Rows   []issues.Risk `json:"rows"`
}

// Reuse an existing immutable import only when the entire selected set,
// identities, observation times and bytes match. Never choose "latest".
func (a *app) statusSnapshot(ctx context.Context, r checkResult, sel device.Selector) string {
	if len(r.Devices) == 0 || r.Environment == "" || r.Source.Selected != len(r.Devices) {
		return ""
	}
	for _, d := range r.Devices {
		if !d.Source.Digest.Valid() || d.Source.BatchID != "" || d.Error != "" || d.Source.Stale {
			return ""
		}
	}
	dir, name, inv, err := a.snapshotInventory(ctx)
	if err != nil || inv == nil || name != r.Environment {
		return ""
	}
	ids, err := snapshot.SetIDsAt(dir)
	if err != nil {
		return ""
	}
	var match string
	for _, id := range ids {
		if ctx.Err() != nil {
			return ""
		}
		set, err := snapshot.OpenBoundSetAt(ctx, dir, name, id, inv)
		if err != nil || set.Manifest.Kind != "configuration" {
			continue
		}
		if a.sameSelection(set, sel, r.Devices) {
			if match != "" {
				return ""
			}
			match = id
		}
	}
	return match
}

func (a *app) sameSelection(set *snapshot.Set, sel device.Selector, ds []report.Device) bool {
	byKey := make(map[string]*snapshot.Member)
	for i := range set.Manifest.Members {
		m := &set.Manifest.Members[i]
		if sel.Match(a.resolved.Classify(m.Device)) {
			byKey[cache.DeviceKey(m.Device, m.Device.Labels["view"])] = m
		}
	}
	if len(byKey) != len(ds) {
		return false
	}
	for _, d := range ds {
		m := byKey[cache.DeviceKey(d.Device, d.Device.Labels["view"])]
		if m == nil || m.Digest != d.Source.Digest || !m.ObservedAt.Equal(d.Source.CapturedAt) || m.Status != "available" {
			return false
		}
	}
	return true
}

// Include the evaluated result, not the wall-clock instant of a read. A
// changed waiver, scope or standard invalidates every previous group handle.
func statusBinding(r checkResult, snapshotID string) (string, error) {
	h := evidence.NewHasher("baseline/status/v1").String("environment", r.Environment).String("standard", string(r.StandardDigest)).String("snapshot", snapshotID)
	for i := range r.Devices {
		d := &r.Devices[i]
		b, err := json.Marshal([]any{d.Device, d.Source.Digest, d.Source.CapturedAt, d.Source.BatchID, d.Source.Stale, d.Error, d.Policy, d.Rules, d.Objects, d.Results, d.PeerCollections})
		if err != nil {
			return "", err
		}
		h.String("member", string(b))
	}
	return string(h.Sum()), nil
}

func (s *managementStatus) bindPriorities(cmd *cobra.Command, r checkResult) error {
	ref, err := statusBinding(r, s.Snapshot)
	if err != nil {
		return err
	}
	s.Assessment = ref
	if s.Pending != nil {
		if err := s.Pending.bind(cmd, ref); err != nil {
			return err
		}
		// The page belongs to the registrations. Keep the assessment count
		// without treating its cursor as a configuration priority.
		return s.projectPriority(cmd.Context(), r, nil, "", 0)
	}
	group, _ := cmd.Flags().GetString("group-ref")
	offset, _ := cmd.Flags().GetInt("offset")
	limit, _ := cmd.Flags().GetInt("limit")
	if limit < 1 || limit > 100 || offset < 0 || group == "" && (offset != 0 || cmd.Flags().Changed("limit") || cmd.Flags().Changed("group-ref")) {
		return usageError("按原优先项查看明细需指定 --group-ref，分页大小为 1–100")
	}
	var selected string
	byRule := map[string]int{}
	top := r.Priorities()
	for i, p := range top[:min(len(top), 5)] {
		id := string(p.Check.ID)
		name, err := bootstrap.ExportedRule(id)
		if err != nil {
			return err
		}
		key := string(evidence.NewHasher("baseline/status-group/v1").String("assessment", ref).String("rule", name).Sum())
		byRule[id] = i
		s.Priority = append(s.Priority, priorityItem{Ref: key, Check: name, Severity: p.Severity.String(), Devices: p.Devices, Findings: p.Findings})
		if key == group {
			selected = id
		}
	}
	if group != "" {
		if selected == "" {
			return usageError("原优先项对应的范围、证据或正式标准已变化，请重新查看总览并选择")
		}
		s.Detail = &statusPage{Group: group, Offset: offset, Rows: []issues.Risk{}}
	}
	return s.projectPriority(cmd.Context(), r, byRule, selected, limit)
}

func (s *managementStatus) projectPriority(ctx context.Context, r checkResult, byRule map[string]int, selected string, limit int) error {
	record := func(row issues.Risk, _ report.Deviation) {
		if !row.Open {
			return
		}
		s.OpenObjects++
		if i, ok := byRule[row.Rule]; ok {
			s.Priority[i].Objects++
		}
		if row.Rule == selected && s.Detail != nil {
			p := s.Detail
			if p.Total >= p.Offset && len(p.Rows) < limit {
				row.Rule = s.Priority[byRule[selected]].Check
				p.Rows = append(p.Rows, row)
			}
			p.Total++
		}
	}
	q := issues.Query{List: record}
	for i := range r.Devices {
		if _, err := q.Project(ctx, r.Environment, &r.Devices[i], r.Checks, r.GeneratedAt); err != nil {
			return err
		}
	}
	if p := s.Detail; p != nil {
		if p.Offset >= p.Total {
			return usageError("明细偏移量超出范围")
		}
		if end := p.Offset + len(p.Rows); end < p.Total {
			p.Next = end
		}
	}
	return nil
}

func (s *managementStatus) renderSummary(out io.Writer) {
	r := s.Summary
	fmt.Fprintf(out, "设备合规 %d　存在偏差 %d　缺少证据 %d　无法检查 %d　未评估 %d\n", r.Compliant, r.Noncompliant, r.Incomplete, r.Unavailable, r.Unassessed)
	fmt.Fprintf(out, "未结检查发现 %d 条　涉及对象偏差 %d 项\n", r.OpenFindings, s.OpenObjects)
	if p := s.Detail; p != nil {
		for _, v := range p.Rows {
			fmt.Fprintf(out, "  %s　%s　%s　%s\n", shortIssue(v.Device), v.Rule, shortIssue(v.Finding), v.Code)
		}
	}
}
