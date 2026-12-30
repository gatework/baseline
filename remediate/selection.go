package remediate

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline/report"
)

// NTPActivationReview marks a first association that would also enable NTP.
// Until both changes can be reviewed together, it has no issuable script.
const NTPActivationReview = "ntp_activation_review"

// FindingBinding is the smallest independently reviewable deviation. A single
// action may require multiple bindings. A port action owns only its own members.
type FindingBinding struct {
	Finding string        `json:"finding_id"`
	Object  string        `json:"object_key"`
	Rule    assess.RuleID `json:"rule"`
	Waived  bool          `json:"waived,omitempty"`
}

func bindingsFor(d report.Device, r report.Result) map[string][]FindingBinding {
	key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
	out := make(map[string][]FindingBinding)
	for _, part := range r.Deviations() {
		object := report.ObjectID(d.Source.Environment, key, part.ObjectKey)
		out[part.Port] = append(out[part.Port], FindingBinding{
			Finding: report.FindingID(object, r.Finding.Rule, part),
			Object:  object, Rule: r.Finding.Rule, Waived: !r.Open(),
		})
	}
	return out
}

func normalizedBindings(rows []FindingBinding) []FindingBinding {
	slices.SortFunc(rows, func(a, b FindingBinding) int {
		if a.Waived != b.Waived {
			if a.Waived {
				return 1
			}
			return -1
		}
		return cmp.Compare(a.Finding, b.Finding)
	})
	return slices.Compact(rows)
}

// BindReview validates the entire selected action graph before a plan can be
// issued. Empty ids is the existing bulk mode: independent changes only.
func BindReview(plans []Plan, digest evidence.Digest, ids []string) (Plan, error) {
	if len(plans) == 0 || len(ids) == 0 && len(plans) != 1 {
		return Plan{}, ErrInvalid
	}
	out := Plan{Schema: PlanSchema, ReportDigest: digest, SelectedFindings: slices.Clone(ids), SavePolicy: plans[0].SavePolicy}
	slices.Sort(out.SelectedFindings)
	selected := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !evidence.Digest(id).Valid() || selected[id] {
			return Plan{}, ErrInvalid
		}
		selected[id] = true
	}
	for _, p := range plans {
		if err := p.Validate(); err != nil {
			return Plan{}, err
		}
		if p.Schema != PlanSchema || p.SavePolicy != out.SavePolicy || p.ReportDigest != "" || len(p.SelectedFindings) > 0 {
			return Plan{}, ErrInvalid
		}
		out.Collections = append(out.Collections, p.Collections...)
		for _, d := range p.Devices {
			if err := restrictScope(&d, selected); err != nil {
				return Plan{}, err
			}
			out.Devices = append(out.Devices, d)
		}
	}
	slices.SortFunc(out.Devices, func(a, b DevicePlan) int { return cmp.Compare(a.Device.ID, b.Device.ID) })
	if len(ids) > 0 {
		if len(out.Devices) == 0 {
			return Plan{}, ErrInvalid
		}
		out.Environment = out.Devices[0].SourceEnvironment
		out.Snapshot = string(out.Devices[0].Snapshot)
	}
	slices.Sort(out.Collections)
	out.Collections = slices.Compact(out.Collections)
	var err error
	out.Waves, err = schedule(out.Devices)
	if err != nil {
		return Plan{}, err
	}
	out.Digest, err = out.checksum()
	if err != nil {
		return Plan{}, err
	}
	if err := out.Validate(); err != nil {
		return Plan{}, err
	}
	return out, nil
}

func restrictScope(d *DevicePlan, selected map[string]bool) error {
	if len(selected) == 0 {
		return d.validateBulkScope()
	}
	d.Actions = slices.DeleteFunc(slices.Clone(d.Actions), func(a Action) bool {
		return !slices.ContainsFunc(a.Findings, func(f FindingBinding) bool { return selected[f.Finding] })
	})
	if len(d.Actions) == 0 || d.UnusedTargets != 0 || !d.targetsInScope() {
		return fmt.Errorf("%w: 指定问题未复现或目标超出确认范围", ErrInvalid)
	}
	return nil
}

func (d DevicePlan) validateBulkScope() error {
	// Legacy callers can filter the report by rule before collecting findings.
	// Refuse a narrowed review even when the same declaration looks independent.
	if slices.ContainsFunc(d.Actions, func(a Action) bool {
		return (len(a.Findings) > 0 || len(a.Stages) > 0) && slices.ContainsFunc(a.Rules, communityRule)
	}) {
		for _, id := range CommunityChecks() {
			if !slices.Contains(d.Checks, id) {
				return fmt.Errorf("%w: SNMP 团体迁移需要同时检查 snmp.community_acl、snmp.default_community 和 snmp.write_community", ErrInvalid)
			}
		}
	}
	for _, a := range d.Actions {
		if a.Reason == NTPActivationReview {
			return fmt.Errorf("%w: 首次配置 NTP 服务器会同时启用服务，请人工联合审查 ntp.enabled 和 ntp.servers", ErrInvalid)
		}
		if len(a.Stages) == 0 {
			continue
		}
		if len(a.Findings) > 1 {
			return fmt.Errorf("%w: 关联动作需要明确选择全部问题，请先使用 issues repair-preview 再逐项指定 --finding-id", ErrInvalid)
		}
		if a.Port != "" {
			override := d.Targets["nac.ports"].Subjects
			if _, named := override[a.Port]; len(override) > 0 && !named {
				return fmt.Errorf("%w: 整改范围含未指定的端口，请逐项指定 --finding-id", ErrInvalid)
			}
		}
	}
	return nil
}

// A target for an unrelated port or line is not authorization to include it.
// Derive the same keys used by scopeTargets before filtering the actions.
func (d DevicePlan) targetsInScope() bool {
	for rule, target := range d.Targets {
		needed := maps.Clone(target.Subjects)
		found := false
		for _, a := range d.Actions {
			if !slices.Contains(a.Rules, rule) {
				continue
			}
			found = true
			if a.Port != "" {
				delete(needed, a.Port)
				continue
			}
			var subject assess.Subject
			if subject.UnmarshalText([]byte(a.Subject)) == nil {
				delete(needed, subject.Key())
			}
		}
		if !found || len(needed) > 0 {
			return false
		}
	}
	return true
}

func (p Plan) validateBindings() error {
	if p.ReportDigest != "" && (p.Schema < 5 || !p.ReportDigest.Valid()) {
		return ErrInvalid
	}
	if len(p.SelectedFindings) == 0 {
		if p.Schema >= 5 && p.SSHPort > 0 {
			for _, d := range p.Devices {
				if err := d.validateBulkScope(); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if p.Environment == "" || !p.ReportDigest.Valid() || !slices.IsSorted(p.SelectedFindings) {
		return ErrInvalid
	}
	at := time.Now()
	found := make(map[string]bool, len(p.SelectedFindings))
	for _, d := range p.Devices {
		if err := p.verifyDevice(d, at, found); err != nil {
			return err
		}
	}
	if len(found) != len(p.SelectedFindings) {
		return fmt.Errorf("%w: 问题集合与已复现的偏差不符", ErrInvalid)
	}
	return nil
}

func (p Plan) verifyDevice(d DevicePlan, at time.Time, found map[string]bool) error {
	source := report.Source{
		TimeBasis: d.SourceTimeBasis, Origin: d.SourceOrigin, Identity: d.SourceIdentity,
		Snapshot: d.Snapshot, CapturedAt: d.CapturedAt, Digest: d.SourceDigest, Status: backup.StatusAvailable,
	}
	if d.SourceEnvironment != p.Environment || string(d.Snapshot) != p.Snapshot || !source.VerifiedForClosureAt(at) || !d.PolicyDigest.Valid() {
		return fmt.Errorf("%w: unverified scope", ErrInvalid)
	}
	if len(d.Actions) == 0 || d.UnusedTargets != 0 || !d.targetsInScope() {
		return ErrInvalid
	}
	for _, a := range d.Actions {
		if len(a.Findings) == 0 || len(a.Stages) == 0 || (a.Status != Manual && a.Status != Ready) {
			return fmt.Errorf("%w: 所选问题尚不能生成计划，请先复核整改预览及阻塞条件", ErrInvalid)
		}
		for _, f := range a.Findings {
			if f.Waived || !evidence.Digest(f.Object).Valid() || !evidence.Digest(f.Finding).Valid() || !slices.Contains(a.Rules, f.Rule) {
				return ErrInvalid
			}
			if _, ok := slices.BinarySearch(p.SelectedFindings, f.Finding); !ok {
				return fmt.Errorf("%w: 该动作还需明确选择关联问题 --finding-id %s", ErrInvalid, f.Finding)
			}
			found[f.Finding] = true
		}
	}
	return nil
}

// RelatedActions traverses shared findings as well as shared actions. Multiple
// declarations of one aggregate finding can reach different native actions.
func RelatedActions(actions []Action, finding string) []Action {
	byID := make(map[string][]int)
	for i, a := range actions {
		for _, f := range a.Findings {
			byID[f.Finding] = append(byID[f.Finding], i)
		}
	}
	queue := []string{finding}
	visited := make([]bool, len(actions))
	out := make([]Action, 0)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, i := range byID[id] {
			if visited[i] {
				continue
			}
			visited[i] = true
			out = append(out, actions[i])
			for _, f := range actions[i].Findings {
				queue = append(queue, f.Finding)
			}
		}
		delete(byID, id)
	}
	return out
}
