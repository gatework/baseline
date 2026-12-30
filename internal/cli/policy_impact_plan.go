package cli

import (
	"context"
	"slices"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

// PlanImpact is a review hint. It cannot authorize a plan or attest execution.
type PlanImpact struct {
	Digest   string `json:"plan_sha256"`
	Devices  int    `json:"devices"`
	Affected int    `json:"potentially_affected_devices"`
	Unknown  int    `json:"unknown_devices"`
}

type planScope struct {
	position int
	digest   evidence.Digest
	checks   []assess.RuleID
}

type reviewedPlans struct {
	members map[string][]planScope
	summary []PlanImpact
}

func (a *app) impactPlans(ctx context.Context, environment string, ids []string) (reviewedPlans, error) {
	if a.env.linked || a.env.OperatorEnvironment != "" || len(ids) > 20 {
		return reviewedPlans{}, usageError("仅可在本机核对最多 20 个已签发计划")
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if seen[id] || !evidence.Digest(id).Valid() {
			return reviewedPlans{}, usageError("计划摘要必须完整且不能重复")
		}
		seen[id] = true
	}
	_, env, members, err := a.snapshotInventory(ctx)
	if err != nil {
		return reviewedPlans{}, err
	}
	if env != environment || env == "" || members == nil {
		return reviewedPlans{}, usageError("缺少与本次试算匹配的环境清单")
	}
	a.stateEnvironment = env
	pub, err := a.planPublisher(ctx)
	if err != nil {
		return reviewedPlans{}, err
	}
	result := reviewedPlans{members: map[string][]planScope{}}
	for i, id := range ids {
		plan, err := pub.ReviewIssued(ctx, id, env)
		if err != nil {
			return reviewedPlans{}, runError(err)
		}
		for _, d := range plan.Devices {
			if !currentDevice(members, d.Device) {
				return reviewedPlans{}, usageError("计划设备与当前环境清单不一致")
			}
			key := cache.DeviceKey(d.Device, d.Device.Labels["view"])
			result.members[key] = append(result.members[key], planScope{position: i, digest: d.PolicyDigest, checks: d.Checks})
		}
		result.summary = append(result.summary, PlanImpact{Digest: id, Devices: len(plan.Devices), Unknown: len(plan.Devices)})
	}
	return result, nil
}

type planMatch struct {
	position int
	affected bool
}

// Positive matches require the entire original check scope. Missing devices,
// filtered rules and uncertain evidence retain the initial unknown count.
func (p reviewedPlans) match(key string, a, b workflow.PolicyResult, deltas []report.PolicyDelta) []planMatch {
	if len(p.members[key]) == 0 || a.Device.Error != "" || b.Device.Error != "" {
		return nil
	}
	matches := make([]planMatch, 0, len(p.members[key]))
	for _, scope := range p.members[key] {
		if len(scope.checks) == 0 || !scope.digest.Valid() {
			continue
		}
		before := scope.fingerprint(a)
		after := scope.fingerprint(b)
		if !before.Valid() || !after.Valid() {
			continue
		}
		affected := before != scope.digest || after != scope.digest
		unknown := false
		for _, d := range deltas {
			if !slices.Contains(scope.checks, d.ID) {
				continue
			}
			affected = affected || d.Affected
			unknown = unknown || slices.Contains(d.Changes, "incomparable")
		}
		if !unknown {
			matches = append(matches, planMatch{position: scope.position, affected: affected})
		}
	}
	return matches
}

func (s planScope) fingerprint(r workflow.PolicyResult) evidence.Digest {
	checks := make([]report.Check, 0, len(s.checks))
	for _, c := range r.Checks {
		if slices.Contains(s.checks, c.ID) {
			checks = append(checks, c)
		}
	}
	if len(checks) != len(s.checks) {
		return ""
	}
	digest, err := remediate.PolicyFingerprint(r.Device, checks)
	if err != nil {
		return ""
	}
	return digest
}

func (p reviewedPlans) summarize(rows []deviceImpact) []PlanImpact {
	out := slices.Clone(p.summary)
	for _, d := range rows {
		for _, m := range d.plans {
			out[m.position].Unknown--
			if m.affected {
				out[m.position].Affected++
			}
		}
	}
	return out
}
