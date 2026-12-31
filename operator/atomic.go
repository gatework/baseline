package operator

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/netops/v2/bootstrap"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/term"
)

// AtomicOperations is the assistant catalog. Only refresh.one can contact a device.
func AtomicOperations() []op.Operation { return atomicCatalog(scope{}) }

// AtomicOperationsForEnvironment fixes the inventory, artifact and policy scope for HTTP.
func AtomicOperationsForEnvironment(environment, artifacts string) []op.Operation {
	return atomicCatalog(scope{environment: environment, artifacts: artifacts, bound: true})
}

const defaultRows = 20
const maxDocument = 63 << 10 // reserve the envelope request ID and transport metadata

func atomicCatalog(s scope) []op.Operation {
	s.readers = new(catalogReaders)
	// Only collect is needed by the refresh adapter. Building all legacy
	// workbook, plan and CLI schemas here makes every short query expensive.
	var collect []op.Operation
	for _, item := range cliOperations() {
		if item.ID == "baseline.collect" {
			configure(s, &item)
			collect = append(collect, item.WithResultVersions(1))
		}
	}
	items := []op.Operation{boundedReplay(modelOperation(s, atomicModel).WithResultVersions(1))}
	for _, item := range replay.Operations(collect, "baseline", s.environment, s.bound) {
		item = item.WithResultVersions(1)
		switch item.ID {
		case "baseline.members":
			items = append(items, membersOperation(s, item))
		case "baseline.current", "baseline.collections":
			items = append(items, boundedReplay(item))
		case "baseline.refresh":
			items = append(items, oneOperation(s, item))
		}
	}
	items = append(items,
		resolveOperation(s), sourceOperation(s),
		query(s, "rules", "按 topic 或 platform 筛选可巡检规则，返回的 rule 可用于单项评估。", "rule topic platform", "", func(ctx context.Context, r *assessmentRun, v *assessmentView) ([]ruleRow, error) { return r.rules(ctx) }),
		query(s, "assess", "按当前策略离线检查单台配置。指定固定快照或批次，objects=true 展开有观测的对象。", "device_key collection_id snapshot_id rule objects view", "device_key", func(ctx context.Context, r *assessmentRun, v *assessmentView) ([]assessmentRow, error) {
			return r.assessments(ctx, v)
		}),
		query(s, "findings", "从固定正式报告或单台固定证据列出问题，默认按严重度、未结状态和对象排序。group_by 汇总整个范围。", "report report_ref device_key collection_id snapshot_id rule patrol_ref group_by group_ref state severity assessment_ref view", "", func(_ context.Context, _ *assessmentRun, v *assessmentView) ([]riskRow, error) { return v.risks, nil }),
		query(s, "diagnose", "以相同证据和 finding_id 解释一个对象。只返回结构化依据和行号。", "report report_ref device_key collection_id snapshot_id finding_id rule assessment_ref", "device_key finding_id", func(_ context.Context, _ *assessmentRun, v *assessmentView) ([]diagnosis, error) {
			return v.detail, nil
		}),
		query(s, "gaps", "独立列出缺证对象及下一步。缺证不能推定合规。", "report report_ref device_key collection_id snapshot_id rule group_ref assessment_ref view", "", func(_ context.Context, _ *assessmentRun, v *assessmentView) ([]gapRow, error) { return v.gaps, nil }),
		query(s, "compare", "比较固定报告与单台新配置的对象状态，不判定同一偏差是否持续。observed_pass 仅表示后次观测通过。", "report report_ref device_key collection_id snapshot_id", "device_key", func(_ context.Context, r *assessmentRun, v *assessmentView) ([]delta, error) { return r.compare() }),
		query(s, "finding.recheck", "按原报告、设备和新证据复验未结问题。配置销项与业务恢复分开。", "report report_ref device_key collection_id snapshot_id finding_id", "device_key", func(ctx context.Context, r *assessmentRun, v *assessmentView) ([]verification, error) {
			return r.recheck(ctx)
		}),
	)
	items = append(items, reportOperations(s)...)
	items = append(items, governanceOperations(s)...)
	return op.DeclareAccess(withPatrol(s, items), []op.AccessGroup{
		{Effect: "read", Permission: "read", Scope: "environment", Names: "rules collections members current"},
		{Effect: "read", Permission: "sensitive_read", Scope: "environment", Names: "patrol review report.list risk.compare device.resolve sources model assess findings diagnose gaps compare finding.recheck standard.explain finding.repair_preview"},
		{Effect: "collect", Permission: "collect", Scope: "observation", Names: "refresh.one"},
	})
}

func boundedReplay(item op.Operation) op.Operation {
	props, _ := item.InputSchema["properties"].(fields)
	if limit, ok := props["limit"].(fields); ok {
		limit["default"] = defaultRows
	}
	invoke := item.Invoke
	item.Invoke = func(ctx context.Context, args fields) (fields, error) {
		args = maps.Clone(args)
		if args == nil {
			args = fields{}
		}
		if _, ok := args["limit"]; !ok {
			args["limit"] = defaultRows
		}
		for {
			doc, err := invoke(ctx, args)
			if err != nil {
				return nil, err
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				return nil, op.ErrResult
			}
			if len(raw) <= maxDocument {
				return doc, nil
			}
			var in assessmentInput
			if decodeInput(args, &in) != nil || in.Limit <= 1 {
				return nil, term.ErrResultLimit
			}
			args["limit"] = in.Limit / 2
		}
	}
	return item
}
func inputSchema(s scope, names, required string) fields {
	props := fields{}
	if !s.bound {
		props["environment"] = fields{"type": "string", "pattern": bootstrap.EnvironmentNamePattern}
	}
	for name := range strings.FieldsSeq(names) {
		switch name {
		case "severity":
			props[name] = fields{"type": "string", "enum": []string{"info", "low", "medium", "high", "critical"}}
		case "state":
			props[name] = fields{"type": "string", "enum": []string{"open", "waived", "all"}}
		case "view":
			props[name] = fields{"type": "string", "enum": []string{"compact", "full"}}
		case "group_by":
			props[name] = fields{"type": "string", "enum": []string{"rule", "site", "platform", "device"}}
		case "latest":
			props[name] = fields{"type": "boolean", "default": false}
		case "target":
			props[name] = fields{"type": "string", "minLength": 1, "maxLength": 256, "description": "精确设备名、资产 ID 或管理地址，不支持模糊匹配"}
		case "report":
			props[name] = fields{"type": "string", "maxLength": 512, "pattern": filePattern, "description": "当前环境工件目录内的正式报告或分片目录"}
		case "objects":
			props[name] = fields{"type": "boolean", "default": false}
		case "collection_id", "rule", "topic", "platform":
			props[name] = fields{"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$"}
		case "limit":
			props[name] = fields{"type": "integer", "minimum": 1, "maximum": 100, "default": defaultRows}
		case "offset":
			props[name] = fields{"type": "integer", "minimum": 0, "maximum": 2147483647}
		default:
			props[name] = fields{"type": "string", "pattern": "^[0-9a-f]{64}$"}
		}
	}
	schema := fields{"type": "object", "additionalProperties": false, "properties": props}
	if required != "" {
		schema["required"] = strings.Fields(required)
	}
	describeInputs(schema, props)
	return schema
}

func decodeInput(args fields, in *assessmentInput) error {
	raw, err := json.Marshal(args)
	if err != nil || json.Unmarshal(raw, in) != nil {
		return op.ErrArguments
	}
	return nil
}

func oneOperation(s scope, refresh op.Operation) op.Operation {
	schema := inputSchema(s, "device_key", "device_key")
	validate := op.InputValidator(schema)
	item := op.Operation{ID: "baseline.refresh.one", Description: "仅在用户明确要求补采且有采集授权时，读取指定单台设备配置。", Effect: "collect", InputSchema: schema, OutputSchema: refresh.OutputSchema}
	item.Invoke = func(ctx context.Context, args fields) (fields, error) {
		if err := validate(args); err != nil {
			return nil, err
		}
		var in assessmentInput
		if err := decodeInput(args, &in); err != nil {
			return nil, err
		}
		return s.refreshOne(ctx, in, refresh)
	}
	return item.WithResultVersions(1)
}

func (in assessmentInput) valid(action string) bool {
	if in.Offset > 0 && in.Revision == "" {
		return false
	}
	if !validSelector(in.Rule) || in.Report != "" && in.ReportRef != "" {
		return false
	}
	if in.PatrolRef != "" && (in.Device == "" || in.Rule == "" || in.Batch == "" && in.ReportRef == "" ||
		in.GroupBy != "" || in.GroupRef != "" || in.State != "" || in.Severity != "") {
		return false
	}
	pinned := (in.Snapshot != "") != (in.Batch != "")
	switch action {
	case "rules":
		return true
	case "sources":
		return (in.ReportRef == "") == (in.Finding == "")
	case "finding.recheck", "compare":
		return pinned && (in.Report != "" || in.ReportRef != "")
	default:
		if in.Report != "" || in.ReportRef != "" {
			return in.Snapshot == "" && in.Batch == ""
		}
		return pinned && in.Device != ""
	}
}

type page[T any] struct {
	Assessment string `json:"assessment_ref,omitempty"`
	View       string `json:"view,omitempty"`
	Evidence   string `json:"evidence_ref,omitempty"`
	Revision   string `json:"revision"`
	Device     string `json:"device_key,omitempty"`
	Summary    totals `json:"summary"`
	Total      int    `json:"total"`
	Offset     int    `json:"offset"`
	Next       int    `json:"next_offset,omitempty"`
	Rows       []T    `json:"rows"`
}
type queryFn[T any] func(context.Context, *assessmentRun, *assessmentView) ([]T, error)

func query[T any](s scope, action, description, names, required string, run queryFn[T]) op.Operation {
	schema := querySchema(s, action, names, required)
	validate := op.InputValidator(schema)
	item := op.Operation{ID: "baseline." + action, Effect: "read", Description: description, InputSchema: schema, OutputSchema: op.ResultSchemaFor[page[T]]()}
	if action == "findings" {
		allowGroupRows(item.OutputSchema)
	}
	narrowResultSchema(item.OutputSchema, action)
	if action == "assess" || action == "findings" || action == "gaps" {
		allowCompact(item.OutputSchema, action)
	}
	item.Invoke = func(ctx context.Context, args fields) (fields, error) {
		return invokeQuery(ctx, s, item.ID, action, args, run, validate)
	}
	return item.WithResultVersions(1)
}

var errRuleRemoved = errors.New("assessment rule no longer in catalog")

func invokeQuery[T any](ctx context.Context, s scope, id, action string, args fields, run queryFn[T], validate func(map[string]any) error) (fields, error) {
	if err := validate(args); err != nil {
		return nil, err
	}
	var in assessmentInput
	if decodeInput(args, &in) != nil || !in.valid(action) {
		return nil, op.ErrArguments
	}
	if in.View == "compact" && in.Limit == 0 {
		in.Limit = 10
	}
	r, err := s.prepareRun(ctx, in, action)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, errRuleRemoved) {
		return fields{"schema": id + ".v1", "status": "partial", "result": nil, "issues": []fields{{"code": "assessment_changed", "field": "rule"}}, "evidence": []evidenceLink{}, "next_actions": []fields{readAction("rules", environmentArg(args), fields{})}}, nil
	}
	if errors.Is(err, errMissingEvidence) {
		return fields{"schema": id + ".v1", "status": "partial", "result": nil, "issues": []fields{{"code": "evidence_unavailable"}}, "evidence": []any{}, "next_actions": []fields{currentAction(in), in.recoverSources()}}, nil
	}
	if err != nil {
		return nil, err
	}
	if changed, err := r.bindAssessment(ctx, action); err != nil {
		return nil, err
	} else if changed {
		return r.restartAssessment(id, args), nil
	}
	v, err := r.view(ctx, action)
	if err != nil {
		return nil, err
	}
	if in.PatrolRef != "" {
		if err := r.narrowPatrol(&v); err != nil {
			return nil, err
		}
	}
	if in.GroupBy != "" {
		if r.fleet == nil {
			groups := issues.NewBreakdown(in.GroupBy, true)
			groups.Add(r.Environment, &r.current.Devices[0], issues.Projection{States: v.states, Gaps: v.gaps}, v.risks)
			v.groups = groups.Rows()
		}
		r.bindGroups(v.groups)
		return renderPage(ctx, id, r, v.totals, v.groups, args)
	}
	rows, err := run(ctx, r, &v)
	if err != nil {
		return nil, err
	}
	if action == "compare" {
		if err := r.describeComparison(ctx, &v); err != nil {
			return nil, err
		}
	}
	if action == "finding.repair_preview" {
		v.totals = totals{Devices: 1, Open: 1}
	}
	if action == "diagnose" || action == "finding.recheck" {
		v.totals = receiptSummary(rows)
	}
	return renderPage(ctx, id, r, v.totals, rows, args)
}

func (r *assessmentRun) bindAssessment(ctx context.Context, action string) (changed bool, err error) {
	if r.Report != "" || (r.Batch == "" && r.Snapshot == "") || action == "finding.recheck" {
		return false, nil
	}
	binding, err := r.assessmentBinding(ctx)
	if err != nil {
		return false, err
	}
	if r.AssessmentRef != "" && r.AssessmentRef != binding {
		return true, nil
	}
	r.AssessmentRef = binding
	return false, nil
}

func (r *assessmentRun) describeComparison(ctx context.Context, v *assessmentView) error {
	c, err := r.compareCoverage(ctx)
	if err != nil {
		return err
	}
	v.Comparison = c
	if c.Comparable == 0 {
		r.notice = "no_comparable_checks"
	} else if c.Unpaired+c.ScopeChanged+c.PolicyChanged+c.Unverified > 0 {
		r.partial = true
	}
	return nil
}

func currentAction(in assessmentInput) fields {
	args := fields{"device_key": in.Device}
	if in.Environment != "" {
		args["environment"] = in.Environment
	}
	return fields{"operation": "baseline.current", "arguments": args}
}

func renderPage[T any](ctx context.Context, id string, r *assessmentRun, summary totals, rows []T, args fields) (fields, error) {
	start, total := r.Offset, len(rows)
	if r.fleet != nil {
		start, total = 0, r.fleet.total
	}
	refs := r.refs()
	rev, err := pageRevision(ctx, id, r, summary, rows, refs)
	if err != nil {
		return nil, err
	}
	if r.Revision != "" && r.Revision != rev {
		return nil, op.RevisionChanged()
	}
	if r.Offset > total {
		return nil, op.ErrArguments
	}
	status, issues := pageStatus(summary, r.partial, rows)
	if r.notice != "" {
		status = "partial"
		issues = []fields{{"code": r.notice}}
	}
	p := page[T]{Assessment: r.AssessmentRef, Revision: rev, Device: r.Device, Summary: summary, Total: total, Offset: r.Offset}
	n := min(cmp.Or(r.Limit, defaultRows), len(rows)-start)
	for {
		p.Rows = slices.Clone(rows[start : start+n])
		if p.Rows == nil {
			p.Rows = []T{}
		}
		actions := []fields{}
		if r.Offset+n < total {
			p.Next = r.Offset + n
			// Never echo artifact paths in the assistant response. Clients with a
			// local report retain the same input and use next_offset + revision.
			if r.Report == "" || r.ReportRef != "" {
				next := r.continuation(id, args, p.Next, rev)
				actions = append(actions, fields{"operation": id, "arguments": next})
			}
		}
		actions = append(actions, followups(id, r, summary, p.Rows, args)...)
		if r.fleet != nil {
			refs = pageLinks(r.fleet, p.Rows)
		}
		result := any(p)
		if r.View == "compact" {
			result = compactResult(p)
		}
		doc := fields{"schema": id + ".v1", "status": status, "result": result, "issues": issues, "evidence": refs, "next_actions": actions}
		raw, err := json.Marshal(doc)
		if err != nil {
			return nil, op.ErrResult
		}
		if len(raw) <= maxDocument {
			return doc, nil
		}
		if n <= 1 {
			return nil, term.ErrResultLimit
		}
		n /= 2
	}
}

func (r *assessmentRun) continuation(id string, args fields, offset int, revision string) fields {
	next := maps.Clone(args)
	if next == nil {
		next = fields{}
	}
	next["offset"], next["revision"] = offset, revision
	if r.AssessmentRef != "" && (id == "baseline.findings" || id == "baseline.gaps") {
		next["assessment_ref"] = r.AssessmentRef
	}
	return next
}

func environmentArg(args fields) string { v, _ := args["environment"].(string); return v }

func pageStatus[T any](summary totals, partial bool, rows []T) (string, []fields) {
	status := "ok"
	issues := []fields{}
	if summary.Open > 0 {
		status = "findings"
	}
	if summary.Gaps > 0 || partial {
		status = "partial"
		issues = append(issues, fields{"code": "incomplete_assessment"})
	}
	for _, value := range rows {
		switch v := any(value).(type) {
		case verification:
			if v.State != "still_open" && v.State != "config_resolved" {
				status = "partial"
			}
		case delta:
			if v.State == "incomparable" {
				status = "partial"
			}
		}
	}
	return status, issues
}

func pageRevision[T any](ctx context.Context, id string, r *assessmentRun, summary totals, rows []T, refs []evidenceLink) (string, error) {
	filter := r.assessmentInput
	filter.Offset, filter.Limit, filter.Revision = 0, 0, ""
	h := sha256.New()
	encoder := json.NewEncoder(h)
	// A fleet window is already bound to the complete validated report.
	// Never hash the page slice or page-specific links into its continuation.
	if r.fleet != nil {
		rows = nil
		refs = nil
	}
	if encoder.Encode([]any{"baseline/sort/v2", id, filter, refs, summary, r.partial, r.notice, r.reportDigest, r.policyDigest}) != nil {
		return "", op.ErrResult
	}
	for i := range rows {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if encoder.Encode(&rows[i]) != nil {
			return "", op.ErrResult
		}
	}
	rev := hex.EncodeToString(h.Sum(nil))
	return rev, nil
}

// Summarize the selected finding or the original report’s open deviations.
func receiptSummary[T any](rows []T) totals {
	t := totals{Devices: 1}
	for _, row := range rows {
		switch x := any(row).(type) {
		case diagnosis:
			if !x.EvidenceComplete {
				t.Gaps++
			}
			if x.Risk.Open {
				t.Open++
			} else {
				t.Waived++
			}
		case verification:
			switch x.State {
			case "still_open":
				t.Open++
			case "waived":
				t.Waived++
			case "config_resolved":
			default:
				t.Gaps++
			}
		}
	}
	return t
}

func (r *assessmentRun) view(ctx context.Context, action string) (assessmentView, error) {
	if r.fleet != nil {
		return r.fleet.view, nil
	}
	// Recheck describes original deviations only. Counting the new report
	// here would add unrelated risks to the receipt.
	if action == "rules" || action == "sources" || action == "finding.recheck" || action == "finding.repair_preview" {
		return assessmentView{}, nil
	}
	v, err := r.project(ctx, action)
	if err == nil && action == "gaps" && len(r.current.Devices) == 1 {
		err = describeGaps(v.gaps, &r.current.Devices[0], r.current.Checks)
	}
	return v, err
}
func querySchema(s scope, action, names, required string) fields {
	schema := inputSchema(s, names+" limit offset revision", required)
	if action == "sources" {
		schema["dependentRequired"] = fields{"report_ref": []string{"finding_id"}, "finding_id": []string{"report_ref"}}
	}
	if action == "findings" || action == "gaps" {
		deps := fields{"group_ref": []string{"report_ref"}}
		if action == "findings" {
			deps["patrol_ref"] = []string{"device_key", "rule"}
		}
		schema["dependentRequired"] = deps
	}
	if action == "finding.repair_preview" {
		return schema
	}
	if action != "rules" && action != "sources" {
		choices := []any{fields{"required": []string{"snapshot_id", "device_key"}}, fields{"required": []string{"collection_id", "device_key"}}}
		switch action {
		case "diagnose", "findings", "gaps":
			schema["not"] = fields{"allOf": []any{
				fields{"anyOf": []any{fields{"required": []string{"report"}}, fields{"required": []string{"report_ref"}}}},
				fields{"anyOf": []any{fields{"required": []string{"assessment_ref"}}, fields{"required": []string{"collection_id"}}, fields{"required": []string{"snapshot_id"}}}},
			}}
			if action == "findings" {
				schema["not"] = fields{"anyOf": []any{schema["not"], fields{"required": []string{"group_by", "group_ref"}}}}
			}
			choices = append(choices, fields{"required": []string{"report"}}, fields{"required": []string{"report_ref"}})
		case "standard.explain":
			choices = append(choices, fields{"required": []string{"report_ref"}})
			schema["not"] = fields{"required": []string{"assessment_ref", "report_ref"}}
		case "finding.recheck", "compare":
			schema["allOf"] = []any{fields{"oneOf": []any{fields{"required": []string{"report"}}, fields{"required": []string{"report_ref"}}}}}
		}
		schema["oneOf"] = choices
	}
	return schema
}
