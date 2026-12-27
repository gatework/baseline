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
		case "baseline.current":
			current := replay.RevisionedCurrent("baseline", s.environment, s.bound)
			items = append(items, boundedReplay(current.WithResultVersions(1)))
		case "baseline.collections":
			items = append(items, boundedReplay(item))
		case "baseline.refresh":
			items = append(items, oneOperation(s, item))
		}
	}
	items = append(items,
		query(s, "rules", "按 topic 或 platform 筛选可巡检规则，返回的 rule 可用于单项评估。", "rule topic platform", "", func(ctx context.Context, r *assessmentRun, v *assessmentView) ([]ruleRow, error) { return r.rules(ctx) }),
		query(s, "assess", "按当前策略离线检查单台配置。指定固定快照或批次，objects=true 展开有观测的对象。", "device_key collection_id snapshot_id rule objects", "device_key", func(ctx context.Context, r *assessmentRun, v *assessmentView) ([]assessmentRow, error) {
			return r.assessments(ctx, v)
		}),
		query(s, "findings", "从固定正式报告或单台固定证据列出问题，按严重度、未结状态和对象排序。", "report device_key collection_id snapshot_id rule", "", func(_ context.Context, _ *assessmentRun, v *assessmentView) ([]riskRow, error) { return v.risks, nil }),
		query(s, "diagnose", "以相同证据和 finding_id 解释一个对象。只返回结构化依据和行号。", "report device_key collection_id snapshot_id finding_id", "device_key finding_id", func(_ context.Context, _ *assessmentRun, v *assessmentView) ([]diagnosis, error) {
			return v.detail, nil
		}),
		query(s, "gaps", "独立列出缺证对象及下一步。缺证不能推定合规。", "report device_key collection_id snapshot_id rule", "", func(_ context.Context, _ *assessmentRun, v *assessmentView) ([]gapRow, error) { return v.gaps, nil }),
		query(s, "compare", "比较固定报告与另一份单台配置。observed_pass 仅表示后次观测通过。", "report device_key collection_id snapshot_id", "report device_key", func(_ context.Context, r *assessmentRun, v *assessmentView) ([]delta, error) { return r.compare() }),
		query(s, "finding.recheck", "按原报告、设备和新证据复验未结问题。配置销项与业务恢复分开。", "report device_key collection_id snapshot_id finding_id", "report device_key", func(ctx context.Context, r *assessmentRun, v *assessmentView) ([]verification, error) {
			return r.recheck(ctx)
		}),
	)
	return op.DeclareAccess(items, []op.AccessGroup{
		{Effect: "read", Permission: "read", Scope: "environment", Names: "rules collections members current"},
		{Effect: "read", Permission: "sensitive_read", Scope: "environment", Names: "model assess findings diagnose gaps compare finding.recheck"},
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
	if !validSelector(in.Rule) {
		return false
	}
	pinned := (in.Snapshot != "") != (in.Batch != "")
	switch action {
	case "rules":
		return true
	case "finding.recheck", "compare":
		return pinned
	default:
		if in.Report != "" {
			return in.Snapshot == "" && in.Batch == ""
		}
		return pinned && in.Device != ""
	}
}

type page[T any] struct {
	Revision string `json:"revision"`
	Device   string `json:"device_key,omitempty"`
	Summary  totals `json:"summary"`
	Total    int    `json:"total"`
	Offset   int    `json:"offset"`
	Next     int    `json:"next_offset,omitempty"`
	Rows     []T    `json:"rows"`
}
type queryFn[T any] func(context.Context, *assessmentRun, *assessmentView) ([]T, error)

func query[T any](s scope, action, description, names, required string, run queryFn[T]) op.Operation {
	schema := inputSchema(s, names+" limit offset revision", required)
	if action != "rules" {
		choices := []any{fields{"required": []string{"snapshot_id", "device_key"}}, fields{"required": []string{"collection_id", "device_key"}}}
		if action == "diagnose" || action == "findings" || action == "gaps" {
			choices = append(choices, fields{"required": []string{"report"}})
		}
		schema["oneOf"] = choices
	}
	validate := op.InputValidator(schema)
	item := op.Operation{ID: "baseline." + action, Effect: "read", Description: description, InputSchema: schema, OutputSchema: op.ResultSchemaFor[page[T]]()}
	item.Invoke = func(ctx context.Context, args fields) (fields, error) {
		if err := validate(args); err != nil {
			return nil, err
		}
		var in assessmentInput
		if decodeInput(args, &in) != nil || !in.valid(action) {
			return nil, op.ErrArguments
		}
		r, err := s.prepareRun(ctx, in, action)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, errMissingEvidence) {
			return fields{"schema": item.ID + ".v1", "status": "partial", "result": nil, "issues": []fields{{"code": "evidence_unavailable"}}, "evidence": []any{}, "next_actions": []fields{currentAction(in)}}, nil
		}
		if err != nil {
			return nil, err
		}
		v, err := r.view(ctx, action)
		if err != nil {
			return nil, err
		}
		rows, err := run(ctx, r, &v)
		if err != nil {
			return nil, err
		}
		if action == "diagnose" || action == "finding.recheck" {
			v.totals = receiptSummary(rows)
		}
		return renderPage(ctx, item.ID, r, v.totals, rows, args)
	}
	return item.WithResultVersions(1)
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
	if r.Offset > total {
		return nil, op.ErrArguments
	}
	refs := r.refs()
	rev, err := pageRevision(ctx, id, r, summary, rows, refs)
	if err != nil {
		return nil, err
	}
	if r.Revision != "" && r.Revision != rev {
		return nil, op.RevisionChanged()
	}
	status, issues := pageStatus(summary, r.partial, rows)
	p := page[T]{Revision: rev, Device: r.Device, Summary: summary, Total: total, Offset: r.Offset}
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
			if r.Report == "" {
				next := maps.Clone(args)
				if next == nil {
					next = fields{}
				}
				next["offset"], next["revision"] = p.Next, rev
				actions = append(actions, fields{"operation": id, "arguments": next})
			}
		}
		if summary.Gaps > 0 && r.Device != "" {
			actions = append(actions, currentAction(assessmentInput{Device: r.Device, Environment: environmentArg(args)}))
		}
		if r.fleet != nil {
			refs = pageLinks(r.fleet, p.Rows)
		}
		doc := fields{"schema": id + ".v1", "status": status, "result": p, "issues": issues, "evidence": refs, "next_actions": actions}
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
	if encoder.Encode([]any{"baseline/sort/v2", id, filter, refs, summary, r.partial, r.reportDigest, r.policyDigest}) != nil {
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
	if action == "rules" || action == "finding.recheck" {
		return assessmentView{}, nil
	}
	v, err := r.project(ctx, action)
	if err == nil && action == "gaps" && len(r.current.Devices) == 1 {
		err = describeGaps(v.gaps, &r.current.Devices[0], r.current.Checks)
	}
	return v, err
}
