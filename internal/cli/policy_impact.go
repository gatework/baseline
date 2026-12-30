package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

// PolicyImpact contains no raw inventory, configuration or policy text. Every
// comparison is against the same snapshot. It is never a saved assessment.
type PolicyImpact struct {
	LayerBasis       string              `json:"layer_basis"`
	Plans            []PlanImpact        `json:"plans,omitempty"`
	PolicyBasis      string              `json:"policy_basis"`
	StandardDigest   evidence.Digest     `json:"standard_sha256"`
	PolicyDigest     evidence.Digest     `json:"policy_sha256"`
	SnapshotID       string              `json:"snapshot_id"`
	Devices          int                 `json:"devices"`
	AffectedDevices  int                 `json:"affected_devices"`
	AffectedObjects  int                 `json:"affected_objects"`
	Applicability    ImpactApplicability `json:"applicability"`
	Counts           map[string]int      `json:"counts"`
	ExceptionChanges int                 `json:"exception_changes"`
	Relaxations      int                 `json:"relaxations"`
	Partial          bool                `json:"partial"`
	LayerTotal       int                 `json:"layer_total"`
	NextLayerOffset  int                 `json:"next_layer_offset,omitempty"`
	Layers           []ImpactLayer       `json:"layers"`
	Total            int                 `json:"total"`
	Revision         evidence.Digest     `json:"revision"`
	NextOffset       int                 `json:"next_offset,omitempty"`
	Rows             []ImpactRow         `json:"rows"`
}

// ImpactApplicability counts candidate device/rule pairs for the requested
// rule, excluding dependency checks pulled into a scoped comparison.
type ImpactApplicability struct {
	Applicable    int `json:"applicable"`
	NotApplicable int `json:"not_applicable"`
	Unsupported   int `json:"unsupported"`
	Disabled      int `json:"disabled"`
	Unknown       int `json:"unknown"`
}

func (c *ImpactApplicability) count(d report.Device, checks []report.Check, focus assess.RuleID) {
	for id, status := range d.CheckStatuses(checks) {
		if focus != "" && id != focus {
			continue
		}
		switch status {
		case report.StatusNotApplicable:
			c.NotApplicable++
		case report.StatusDisabled:
			c.Disabled++
		case report.StatusUnsupported:
			c.Unsupported++
		case report.StatusIncomplete, report.StatusError:
			c.Unknown++
		case report.StatusPass, report.StatusFail, report.StatusWaived:
			if d.RuleIncomplete(id) {
				c.Unknown++
			} else {
				c.Applicable++
			}
		}
	}
}

// ImpactLayer numbers layers in declaration order rather than projecting names.
type ImpactLayer struct {
	Basis        string   `json:"basis"`
	Index        int      `json:"index"`
	Matched      int      `json:"matched"`
	Unmatched    int      `json:"unmatched"`
	Shadowed     int      `json:"shadowed"`
	NewlyMatched int      `json:"newly_matched,omitempty"`
	Sample       []string `json:"sample_device_keys,omitempty"`
}

// ImpactRow contains a stable object identity and all independent effects.
type ImpactRow struct {
	report.PolicyDelta
	Device string `json:"device_key"`
	Object string `json:"object_key"`
	Rule   string `json:"rule"`
}

func (r ImpactRow) priority() int {
	switch {
	case len(r.Relaxations) > 0:
		return 0
	case slices.Contains(r.Changes, "introduced"):
		return 1
	case r.Partial || slices.Contains(r.Changes, "incomparable"):
		return 2
	default:
		return 3
	}
}

type deviceImpact struct {
	applicability                   ImpactApplicability
	key                             string
	plans                           []planMatch
	rows                            []ImpactRow
	before, after                   []string
	beforeEffective, afterEffective map[string]bool
	partial                         bool
	affected                        int
}

func (o checkOptions) validateImpact(a *app, cmd *cobra.Command) error {
	if a.snapshotID == "" || a.policy == "" {
		return usageError("--impact 需要 --snapshot 和 --policy")
	}
	if o.limit < 1 || o.limit > 100 || o.offset < 0 {
		return usageError("--impact 要求 --limit 为 1–100，--offset 为非负数")
	}
	if o.layerOffset < 0 || o.layerOffset > 0 && o.offset > 0 {
		return usageError("--layer-offset 须非负，层和对象须分别续页")
	}
	continuation := o.offset > 0 || o.layerOffset > 0
	if continuation && !evidence.Digest(o.revision).Valid() || !continuation && o.revision != "" {
		return usageError("--impact 续页需要首轮返回的 --revision")
	}
	if a.read.Live || o.format == "matrix" || o.all {
		return usageError("--impact 仅支持离线试算和文本或 JSON 输出")
	}
	for _, key := range []string{"collect", "inventory", "export", "save", "details", "detail", "fail-on", "max-age"} {
		if cmd.Flags().Changed(key) {
			return usageError("--impact 不能与 --%s 同用", key)
		}
	}
	return nil
}

func (a *app) policyImpact(cmd *cobra.Command, o checkOptions, filter device.Selector) error {
	if err := o.validateImpact(a, cmd); err != nil {
		return err
	}
	ctx := cmd.Context()
	cfg, err := a.load(ctx)
	if err != nil {
		return err
	}
	if cfg.Pinned == nil || cfg.Snapshot != a.snapshotID || !a.trialDigest.Valid() {
		return usageError("--impact 需要明确指定归属当前环境的快照和候选策略")
	}
	at := a.env.Now()
	clock := func() time.Time { return at }
	formal, err := bootstrap.BuildAt(ctx, cfg.WithPolicy(a.formalPolicy), cfg.Logger, clock)
	if err != nil {
		return err
	}
	trial, err := bootstrap.BuildAt(ctx, cfg, cfg.Logger, clock)
	if err != nil {
		return err
	}
	selection, err := formal.Runner.Select(ctx, filter)
	if err != nil {
		return err
	}
	ids, err := impactChecks(formal, trial, o)
	if err != nil {
		return err
	}
	query := impactQuery{formal: formal, trial: trial, snapshot: cfg.Snapshot, environment: cfg.Environment, ids: ids, at: at}
	if len(o.reviewPlans) > 0 {
		query.plans, err = a.impactPlans(ctx, cfg.Environment, o.reviewPlans)
		if err != nil {
			return err
		}
	}
	impact, err := query.run(ctx, selection)
	if err != nil {
		return err
	}
	if err := impact.page(o); err != nil {
		return err
	}
	if err := impact.write(cmd, o.format); err != nil {
		return err
	}
	if impact.Partial {
		return errIncomplete
	}
	return nil
}

// Resolve filters against the union, including removed custom rules.
func impactChecks(formal, trial *bootstrap.App, o checkOptions) ([]assess.RuleID, error) {
	metas := formal.Catalog.Metas()
	for _, m := range trial.Catalog.Metas() {
		if _, ok := formal.Catalog.Lookup(m.ID); !ok {
			metas = append(metas, m)
		}
	}
	return workflow.SelectChecks(metas, o.topics, o.checks)
}

type impactQuery struct {
	focus                 assess.RuleID
	plans                 reviewedPlans
	formal, trial         *bootstrap.App
	snapshot, environment string
	ids                   []assess.RuleID
	at                    time.Time
}

func (q impactQuery) run(ctx context.Context, selection workflow.Selection) (PolicyImpact, error) {
	p := PolicyImpact{
		LayerBasis:  "declaration_order",
		PolicyBasis: policyTrial, StandardDigest: q.formal.Policy.Digest(),
		PolicyDigest: q.trial.Policy.Digest(), SnapshotID: q.snapshot,
		Counts: make(map[string]int), Rows: []ImpactRow{}, Layers: []ImpactLayer{},
	}
	names := make(map[assess.RuleID]string, len(q.ids))
	for _, id := range q.ids {
		name, err := bootstrap.ExportedRule(string(id))
		if err != nil {
			return PolicyImpact{}, err
		}
		names[id] = name
	}
	pair := workflow.PolicyPair{Formal: q.formal.Runner, Trial: q.trial.Runner, IDs: q.ids, At: q.at}
	rows, err := workflow.ComparePolicies(ctx, selection, pair, q.project(names))
	if err != nil {
		return PolicyImpact{}, err
	}
	p.Devices = len(rows)
	p.Plans = q.plans.summarize(rows)
	p.Partial = slices.ContainsFunc(p.Plans, func(plan PlanImpact) bool { return plan.Unknown > 0 })
	p.addLayers(policyFormal, q.formal.Policy.LayerNames(), rows)
	p.addLayers(policyTrial, q.trial.Policy.LayerNames(), rows)
	p.LayerTotal = len(p.Layers)
	for i := range rows {
		p.Total += len(rows[i].rows)
	}
	p.Rows = make([]ImpactRow, 0, p.Total)
	for _, d := range rows {
		if err := ctx.Err(); err != nil {
			return PolicyImpact{}, err
		}
		if d.affected > 0 {
			p.AffectedDevices++
			p.AffectedObjects += d.affected
		}
		p.Partial = p.Partial || d.partial
		p.Applicability.Applicable += d.applicability.Applicable
		p.Applicability.Disabled += d.applicability.Disabled
		p.Applicability.Unsupported += d.applicability.Unsupported
		p.Applicability.NotApplicable += d.applicability.NotApplicable
		p.Applicability.Unknown += d.applicability.Unknown
		for _, row := range d.rows {
			if len(row.Relaxations) > 0 {
				p.Relaxations++
			}
			for _, change := range row.Changes {
				p.Counts[change]++
			}
		}
		p.Rows = append(p.Rows, d.rows...)
	}
	p.ExceptionChanges = q.formal.Policy.AddedExceptions(q.trial.Policy, selection.Devices(), q.ids, q.at)
	slices.SortFunc(p.Rows, func(a, b ImpactRow) int {
		return cmp.Or(cmp.Compare(a.priority(), b.priority()), cmp.Compare(a.Device, b.Device), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Object, b.Object))
	})
	rev, err := p.revision(q, selection)
	if err != nil {
		return PolicyImpact{}, err
	}
	p.Revision = rev
	return p, nil
}

func (q impactQuery) project(names map[assess.RuleID]string) func(workflow.PolicyResult, workflow.PolicyResult) deviceImpact {
	return func(a, b workflow.PolicyResult) deviceImpact {
		d := a.Device.Device
		key := cache.DeviceKey(d, d.Labels["view"])
		result := deviceImpact{key: key,
			before: a.Device.Layers, after: b.Device.Layers,
			beforeEffective: a.Device.EffectiveLayers(), afterEffective: b.Device.EffectiveLayers(),
			partial: a.Device.Error != "" || b.Device.Error != "",
		}
		result.applicability.count(b.Device, b.Checks, q.focus)
		seen := make(map[string]bool)
		deltas := report.CompareCurrentPolicy(a.Device, a.Checks, b.Device, b.Checks)
		result.plans = q.plans.match(key, a, b, deltas)
		for _, delta := range deltas {
			object := issues.ObjectID(q.environment, key, delta.Subject)
			result.rows = append(result.rows, ImpactRow{
				Device: key, Object: object, Rule: names[delta.ID], PolicyDelta: delta,
			})
			if delta.Affected && (delta.Before != delta.After || delta.After != report.StatusNotApplicable && delta.After != report.StatusUnsupported && delta.After != report.StatusDisabled) {
				seen[object] = true
			}
			result.partial = result.partial || delta.Partial
		}
		result.affected = len(seen)
		return result
	}
}

func (p *PolicyImpact) addLayers(basis string, names []string, devices []deviceImpact) {
	positions := make(map[string]int, len(names))
	for i, name := range names {
		positions[name] = len(p.Layers)
		p.Layers = append(p.Layers, ImpactLayer{Basis: basis, Index: i + 1, Unmatched: p.Devices})
	}
	for _, d := range devices {
		layers, effective := d.before, d.beforeEffective
		if basis == policyTrial {
			layers, effective = d.after, d.afterEffective
		}
		for _, layer := range layers {
			index, ok := positions[layer]
			if !ok {
				continue
			}
			l := &p.Layers[index]
			l.Matched++
			if basis == policyTrial && !slices.Contains(d.before, layer) {
				l.NewlyMatched++
			}
			if len(l.Sample) < 3 {
				l.Sample = append(l.Sample, d.key)
			}
			l.Unmatched--
			if !effective[layer] {
				l.Shadowed++
			}
		}
	}
}

func (p *PolicyImpact) revision(q impactQuery, selection workflow.Selection) (evidence.Digest, error) {
	h := evidence.NewHasher("baseline/policy-impact/v1").String("environment", q.environment)
	h.String("date", q.at.Format(time.DateOnly))
	for _, d := range selection.Devices() {
		h.String("device", cache.DeviceKey(d, d.Labels["view"]))
	}
	for _, rule := range q.ids {
		h.String("rule", string(rule))
	}
	for _, row := range p.Rows {
		data, err := json.Marshal(row)
		if err != nil {
			return "", err
		}
		h.String("row", string(data))
	}
	summary := *p
	summary.Rows = nil
	data, err := json.Marshal(summary)
	if err != nil {
		return "", err
	}
	return h.String("summary", string(data)).Sum(), nil
}

func (p *PolicyImpact) page(o checkOptions) error {
	if o.offset > len(p.Rows) || o.layerOffset > len(p.Layers) ||
		(o.offset > 0 || o.layerOffset > 0) && o.revision != string(p.Revision) {
		return usageError("试算范围或内容已变化，请从首页重新查询")
	}
	// Each layer can carry three full device digests. Bound that independent
	// dimension as well as row count and encoded size on every transport.
	endLayer := min(o.layerOffset+32, len(p.Layers))
	if o.offset > 0 {
		p.Layers = []ImpactLayer{}
	} else {
		if endLayer < len(p.Layers) {
			p.NextLayerOffset = endLayer
		}
		p.Layers = p.Layers[o.layerOffset:endLayer]
	}
	if o.layerOffset > 0 {
		p.Rows = []ImpactRow{}
		return nil
	}
	end := min(o.offset+o.limit, len(p.Rows))
	size := 0
	for i := o.offset; i < end; i++ {
		data, err := json.Marshal(p.Rows[i])
		if err != nil {
			return err
		}
		size += len(data) + 1
		if size > 40<<10 && i > o.offset {
			end = i
			break
		}
	}
	if end < len(p.Rows) {
		p.NextOffset = end
	}
	p.Rows = p.Rows[o.offset:end]
	return nil
}

func displayImpact(codes []string) string {
	if len(codes) == 0 {
		return "无"
	}
	out := make([]string, len(codes))
	for i, code := range codes {
		out[i] = cmp.Or(impactLabels[code], code)
	}
	return strings.Join(out, "、")
}

func (p *PolicyImpact) write(cmd *cobra.Command, format string) error {
	if format == "json" {
		return writeResult(cmd, p)
	}
	out := cmd.OutOrStdout()
	if _, err := fmt.Fprintf(out, "候选策略影响试算  设备 %d  受影响设备 %d  受影响对象 %d  放宽项 %d\n正式策略 %s  候选策略 %s\n",
		p.Devices, p.AffectedDevices, p.AffectedObjects, p.Relaxations, p.StandardDigest, p.PolicyDigest); err != nil {
		return runError(err)
	}
	fmt.Fprintf(out, "需复核的新增、变更或延长豁免 %d 条（按设备范围，含未触发项）\n", p.ExceptionChanges)
	c := p.Applicability
	fmt.Fprintf(out, "候选要求（按设备和检查项）  适用 %d  不适用 %d  不支持 %d  已停用 %d  未知 %d\n", c.Applicable, c.NotApplicable, c.Unsupported, c.Disabled, c.Unknown)
	if p.Partial {
		fmt.Fprintln(out, "部分证据不足，无法比较的对象不能计作已整改。")
	}
	for _, plan := range p.Plans {
		if _, err := fmt.Fprintf(out, "已签发计划 %s  可能受影响设备 %d  无法核验 %d\n", plan.Digest, plan.Affected, plan.Unknown); err != nil {
			return runError(err)
		}
	}
	for _, l := range p.Layers {
		if _, err := fmt.Fprintf(out, "%s 第 %d 层  命中 %d  未命中 %d  无生效字段 %d\n",
			l.Basis, l.Index, l.Matched, l.Unmatched, l.Shadowed); err != nil {
			return runError(err)
		}
	}
	for _, r := range p.Rows {
		if _, err := fmt.Fprintf(out, "%s  %s  %s  %s → %s  变化 %v  参数 %v  放宽 %v\n",
			shortIssue(r.Device), r.Rule, shortIssue(r.Object), r.Before.Chinese(), r.After.Chinese(), displayImpact(r.Changes), displayImpact(r.ChangedParameters), displayImpact(r.Relaxations)); err != nil {
			return runError(err)
		}
	}
	if p.NextLayerOffset > 0 {
		if _, err := fmt.Fprintf(out, "策略层续页  --layer-offset %d --revision %s\n", p.NextLayerOffset, p.Revision); err != nil {
			return runError(err)
		}
	}
	if p.NextOffset > 0 {
		if _, err := fmt.Fprintf(out, "续页  --offset %d --revision %s\n", p.NextOffset, p.Revision); err != nil {
			return runError(err)
		}
	}
	_, err := fmt.Fprintln(out, "试算只比较标准，不能证明设备已整改。")
	return runError(err)
}
