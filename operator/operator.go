// Package operator exposes the Baseline operator tasks to linked clients.
package operator

import (
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	app "github.com/gatework/baseline/internal/bootstrap"

	domain "github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/survey"
	"github.com/gatework/netops/v2/bootstrap"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/term"
)

// Operations exposes the CLI's environment selection for stdio clients.
func Operations() []op.Operation { return operations(scope{}) }

// OperationsForEnvironment pins the HTTP catalog to one environment and its artifact root.
func OperationsForEnvironment(environment, artifactRoot string) []op.Operation {
	return operations(scope{environment: environment, artifacts: artifactRoot, bound: true})
}

type capabilityInput struct {
	Environment string `json:"environment,omitempty"`
}

type scope struct {
	readers                *catalogReaders
	environment, artifacts string
	bound                  bool
}
type fields = map[string]any
type invocationKey struct{}

// A handoff is rendered by the protocol without opening the referenced file.
const filePattern = "^[^./\\\\\\x00\\r\\n][^/\\\\\\x00\\r\\n]*(/[^./\\\\\\x00\\r\\n][^/\\\\\\x00\\r\\n]*)*$"

func routes() []op.Route {
	const common = "check topic fail-on details limit parallel quiet"
	const standard = "snapshot check min-samples exact-endpoints"
	const edit = standard + " select params recommendation"
	routes := []op.Route{
		{Path: "status", Effect: "read", Flags: "snapshot offset limit pending since until reason"},
		{Path: "waivers", Effect: "read", Flags: "days state limit offset"},
		{Path: "standard.show", Effect: "read", Flags: "snapshot check"},
		{Path: "standard.suggest", Effect: "read", Flags: standard, Required: "snapshot"},
		{Path: "standard.preview", Effect: "read", Flags: edit + " offset layer-offset revision limit", Required: "snapshot check select"},
		{Path: "standard.save", Effect: "plan", Flags: edit + " confirm name", Required: "snapshot check select confirm name", Fixed: []string{"--offline"}},
		{Path: "cache.status", Effect: "read", Flags: "snapshot collection"},
		{Path: "cache.import", Effect: "collect"},
		{Path: "cache.import", Action: "preview", Effect: "read", Fixed: []string{"--dry-run"}},
		{Path: "snapshot.list", Effect: "read", Flags: "kind"}, {Path: "snapshot.show", Effect: "read", Operands: "target"},
		{Path: "collect", Effect: "collect", Flags: "all dimension max-age parallel quiet"},
		{Path: "collect", Action: "preview", Effect: "read", Flags: "all dimension max-age parallel quiet", Fixed: []string{"--dry-run"}},
		{Path: "checks", Effect: "read", Flags: "topic topics"}, {Path: "capabilities", Effect: "read"},
		{Path: "recheck", Effect: "read", Flags: "check snapshot parallel quiet"},
		{Path: "recheck", Action: "collect", Effect: "collect", Flags: "check parallel quiet", Fixed: []string{"--collect"}},
		{Path: "change", Action: "plan", Effect: "plan", Flags: "topic check snapshot parallel", Fixed: []string{"--offline"}},
		{Path: "change", Action: "show", Effect: "read"},
		{Path: "change", Action: "show_file", Effect: "read"},
		{Path: "change", Action: "export", Effect: "plan", Fixed: []string{"--offline"}},
		{Path: "change", Action: "apply", Effect: "operator_cli"}, {Path: "change", Action: "verify", Effect: "verify"},
		{Path: "survey", Action: "draft", Effect: "plan", Flags: "snapshot parallel min-samples exact-endpoints", Fixed: []string{"--offline"}},
		{Path: "check", Action: "impact", Effect: "read", Flags: "snapshot check topic limit offset layer-offset revision", Required: "snapshot", Fixed: []string{"--impact"}},
		{Path: "check", Action: "trial", Effect: "read", Flags: common + " snapshot"},
		{Path: "check", Action: "trial.export", Effect: "plan", Flags: common + " snapshot", Fixed: []string{"--offline"}},
		{Path: "settings.show", Effect: "read"}, {Path: "settings.validate", Effect: "read"},
		{Path: "settings.import", Effect: "operator_cli"},
		{Path: "settings.import", Action: "preview", Effect: "read", Flags: "replace", Fixed: []string{"--dry-run"}},
	}
	for _, path := range []string{"check", "report"} {
		routes = append(routes, op.Route{Path: path, Effect: "read", Flags: common + " snapshot"},
			op.Route{Path: path, Action: "collect", Effect: "collect", Flags: common + " all max-age", Fixed: []string{"--collect"}},
			op.Route{Path: path, Action: "live", Effect: "collect", Flags: common, Fixed: []string{"--live"}},
			op.Route{Path: path, Action: "export", Effect: "plan", Flags: common + " snapshot", Fixed: []string{"--offline"}})
	}
	for _, q := range []op.Route{
		{Path: "survey", Flags: "parallel min-samples exact-endpoints"}, {Path: "coverage", Flags: "parallel"}, {Path: "explain", Flags: "device interface", Operands: "target"},
	} {
		live := q
		live.Action, live.Effect, live.Fixed = "live", "collect", []string{"--live"}
		q.Flags, q.Effect = q.Flags+" snapshot", "read"
		routes = append(routes, q, live)
	}
	return append(routes, op.Route{Path: "recheck", Action: "live", Effect: "collect", Flags: "check parallel quiet", Fixed: []string{"--live"}})
}

func cliOperations() []op.Operation {
	return op.Catalog(domain.OperatorCommands(), func(ctx context.Context, args []string, out, errOut io.Writer) int {
		c, ok := ctx.Value(invocationKey{}).(*invocation)
		if !ok {
			return domain.ExitError
		}
		return c.run(ctx, args, out, errOut)
	}, routes())
}

func operations(s scope) []op.Operation {
	items := cliOperations()
	for i := range items {
		configure(s, &items[i])
	}
	items = append(items, replay.Operations(items, "baseline", s.environment, s.bound)...)
	items = withPatrol(s, append(items, modelOperation(s, baselineModel)))
	for i := range items {
		items[i] = items[i].WithResultVersions(1)
	}
	if s.bound {
		return managedAccess(items)
	}
	return items
}

type checksInput struct {
	Environment string   `json:"environment,omitempty"`
	Topic       []string `json:"topic,omitempty"`
	Topics      bool     `json:"topics,omitempty"`
}

func (s scope) metadata(ctx context.Context, environment string) (app.Config, error) {
	if s.bound && environment != "" {
		return app.Config{}, op.ErrArguments
	}
	home, _ := os.UserHomeDir()
	env := bootstrap.Env{App: app.Name, Home: home, Environ: bootstrap.Environ(os.Environ())}
	if env.Managed() && (s.bound || environment != "") {
		env.Environ["GATEWORK_ENVIRONMENT"] = environment
		if s.bound {
			env.Environ["GATEWORK_ENVIRONMENT"] = s.environment
		}
	}
	cfg, err := app.LoadSettings(ctx, "", env.Environ, home, false)
	if err != nil {
		return app.Config{}, err
	}
	bound := s.environment
	if !s.bound {
		name, source, profile, err := env.SuiteProfile(ctx, environment, cfg.Environment)
		if err != nil {
			return app.Config{}, err
		}
		if source != "default" || profile != nil {
			bound = name
		}
	}
	if bound != "" && cfg.Environment != "" && cfg.Environment != bound {
		return app.Config{}, bootstrap.ErrConfig
	}
	if bound != "" {
		cfg.Environment = bound
	}
	return cfg, nil
}

// Keep settings paths and raw selector values local to the caller's process.
func metadataError(err error) error {
	switch {
	case err == nil, errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), errors.Is(err, op.ErrArguments):
		return err
	}
	if issue, ok := term.IssueOf(domain.ClassifyError(err)); ok {
		if issue.Code == "invalid_arguments" {
			return term.WithIssue(op.ErrArguments, issue)
		}
		return term.WithIssue(bootstrap.ErrConfig, issue)
	}
	return term.WithIssue(bootstrap.ErrConfig, term.Issue{Code: "invalid_config"})
}

func (s scope) capabilities(ctx context.Context, in capabilityInput) ([]app.RepairCapability, error) {
	cfg, err := s.metadata(ctx, in.Environment)
	if err != nil {
		return nil, metadataError(err)
	}
	rows, err := app.Capabilities(ctx, cfg.Policy)
	return rows, metadataError(err)
}

func (s scope) checks(ctx context.Context, in checksInput) ([]app.CheckDescription, error) {
	cfg, err := s.metadata(ctx, in.Environment)
	if err != nil {
		return nil, metadataError(err)
	}
	rows, err := cfg.Checks(ctx, in.Topic)
	return rows, metadataError(err)
}

func (s scope) topics(ctx context.Context, in checksInput) ([]app.TopicRow, error) {
	rows, err := s.checks(ctx, in)
	if err != nil {
		return nil, err
	}
	return app.Topics(rows), nil
}

func (s scope) bindMetadata(item *op.Operation, id string) {
	if id == "checks" {
		checks := op.BindQuery(*item, s.checks)
		topics := op.BindQuery(*item, s.topics)
		item.Invoke = func(ctx context.Context, in fields) (fields, error) {
			if in["topics"] == true {
				return topics.Invoke(ctx, in)
			}
			return checks.Invoke(ctx, in)
		}
	} else {
		*item = op.BindQuery(*item, s.capabilities)
	}
}

func configure(s scope, item *op.Operation) {
	if item.ID == "baseline.check.impact" {
		item.ID = "baseline.policy.impact"
	}
	id := strings.TrimPrefix(item.ID, "baseline.")
	item.OutputSchema = domain.OperationSchema(id, item.Effect)
	props, _ := item.InputSchema["properties"].(fields)
	if s.bound {
		delete(props, "environment")
	}
	if item.Effect == "operator_cli" {
		handoff(s, id, item, props)
		return
	}
	if s.bound && (strings.HasPrefix(id, "settings.") || strings.HasPrefix(id, "change.") && id != "change.plan") {
		delete(props, "select")
		delete(props, "exclude")
	}
	// A staged file is a CLI --show argument, not a flag named after
	// the provider action. Keep the typed input and handler unchanged.
	if id == "change.show_file" {
		item.Route = []string{"baseline", "change", "--show", "FILE"}
	}
	declare(item, id, props)
	if id == "capabilities" || id == "checks" {
		delete(props, "select")
		delete(props, "exclude")
		s.bindMetadata(item, id)
		return
	}
	bindInvocation(s, item, id, props)
}

func bindInvocation(s scope, item *op.Operation, id string, props fields) {
	// Catalogs may compact their operation slice in place. Bind the route's
	// own schema and ID before returning its handler to another package.
	invoke, operationID := item.Invoke, item.ID
	required, _ := item.InputSchema["required"].([]string)
	required = slices.Clone(required)
	props = maps.Clone(props)
	item.Invoke = func(ctx context.Context, in fields) (result fields, err error) {
		for key := range in {
			if props[key] == nil {
				return invalid(id), nil
			}
		}
		for _, k := range required {
			if in[k] == nil {
				return invalid(id), nil
			}
		}
		args := maps.Clone(in)
		c := invocation{scope: s, id: id}
		defer func() {
			c.files.Close()
			if finishErr := c.publication.Finish(ctx, c.published); finishErr != nil {
				err = errors.Join(err, finishErr)
			}
		}()
		if err := c.prepare(ctx, args); err != nil {
			doc := invalid(id)
			if field, ok := errors.AsType[bootstrap.FieldError](err); ok {
				doc["issues"] = []any{fields{"code": "invalid_config", "field": string(field), "reason": "invalid_value"}}
			}
			return doc, ctx.Err()
		}
		doc, err := invoke(context.WithValue(ctx, invocationKey{}, &c), args)
		if err != nil {
			return nil, err
		}
		if id == "status" {
			c.statusActions(doc, in)
		}
		if id == "policy.impact" {
			doc["operation"] = operationID
		}
		return c.finish(ctx, doc)
	}
}

func declare(item *op.Operation, id string, props fields) {
	addFile := func(key string, required bool) {
		props[key] = fields{"type": "string", "minLength": 1, "pattern": filePattern, "description": "当前环境工件目录中的相对路径"}
		if required {
			names, _ := item.InputSchema["required"].([]string)
			item.InputSchema["required"] = append(slices.Clone(names), key)
		}
	}
	switch id {
	case "cache.import", "cache.import.preview", "settings.import.preview", "change.show_file":
		addFile("file", true)
	case "settings.validate":
		addFile("file", false)
	case "change.plan":
		addFile("report", false)
		addFile("targets", false)
		declareFindingScope(item, props)
	case "explain":
		addFile("report", false)
	case "recheck", "recheck.live", "recheck.collect":
		addFile("report", true)
		item.Description += " 回执过大时用 check 缩小范围，或用独立 baseline recheck --json --bundle 保存完整回执。"
	case "change.export":
		addFile("file", false)
		props["reference"] = fields{"type": "string", "pattern": "^[a-f0-9]{64}$"}
		item.InputSchema["oneOf"] = []any{fields{"required": []string{"file"}}, fields{"required": []string{"reference"}}}
	case "change.verify":
		props["reference"] = fields{"type": "string", "pattern": "^[a-f0-9]{32}$"}
	}
	declareSurvey(id, props)
	declareGovernance(item, id, props)
	if dim, ok := props["dimension"].(fields); ok {
		dim["items"] = fields{"type": "string", "enum": []string{"configuration"}}
	}
	switch id {
	case "change.plan", "collect":
		props["export"] = fields{"type": "boolean", "description": "导出原生工件并返回相对路径"}
	case "policy.impact":
		item.Description = "在指定固定快照比较正式标准和候选策略工件，给出范围、放宽项和逐对象变化。仅试算，不销项。"
		props["limit"] = fields{"type": "integer", "minimum": 1, "maximum": 100, "default": 50}
		props["revision"] = fields{"type": "string", "pattern": "^[0-9a-f]{64}$"}
		addFile("policy", true)
	case "check.trial", "check.trial.export":
		addFile("policy", true)
	}
	declareFormats(item, id, props)
	if f, ok := props["kind"].(fields); ok {
		f["enum"] = []string{"configuration", "runtime"}
	}
	describe(item, id)
}

func describe(item *op.Operation, id string) {
	descriptions := map[string]string{
		"check.trial":        "离线试算临时策略，报告记录策略摘要与试算来源。",
		"check.trial.export": "导出含试算用途和策略摘要的离线报告。",
		"change.export":      "导出已审阅计划的逐设备、逐阶段原生脚本。",
		"change.show_file":   "离线审阅工件目录中的原生计划。",
		"survey.draft":       "从所选配置生成策略 YAML 草案，未达到推荐条件时返回分布，不发布工件。",
	}
	switch {
	case descriptions[id] != "":
		item.Description = descriptions[id]
	case strings.HasSuffix(id, ".export"):
		item.Description = "按环境策略离线检查并导出原生报告。"
	case strings.HasSuffix(id, ".live"):
		item.Description = "在线读取当前设备配置：" + item.Description
	case strings.HasSuffix(id, ".preview"):
		item.Description = "仅预览：" + item.Description
	}
}

func invalid(id string) fields {
	return term.OperationDocument("baseline."+id, "", fields{"schema": term.OperationSchema, "result_version": 1, "status": "invalid", "result": nil, "evidence": []any{}, "issues": []any{fields{"code": "invalid_arguments"}}, "next_actions": []any{}})
}

func surveyOptions(id string) bool {
	return strings.HasPrefix(id, "survey") || id == "standard.suggest" || id == "standard.preview" || id == "standard.save"
}

func declareGovernance(item *op.Operation, id string, props fields) {
	switch id {
	case "status":
		props["group_ref"] = fields{"type": "string", "pattern": "^[a-f0-9]{64}$"}
		props["limit"] = fields{"type": "integer", "minimum": 1, "maximum": 100}
		props["offset"] = fields{"type": "integer", "minimum": 0}
		props["reason"] = fields{"type": "string", "enum": domain.PendingReasons(), "description": "待验原因，仅配合 pending=true 使用"}
		item.InputSchema["dependentRequired"] = fields{"offset": []string{"group_ref"}, "since": []string{"pending"}, "until": []string{"pending"}, "reason": []string{"pending"}}
	case "waivers":
		props["state"] = fields{"type": "string", "enum": []string{"all", "active", "expiring", "expired", "unmatched"}}
		props["days"] = fields{"type": "integer", "minimum": 0, "maximum": 365, "default": 7}
		props["limit"] = fields{"type": "integer", "minimum": 1, "maximum": 100, "default": 50}
		props["offset"] = fields{"type": "integer", "minimum": 0}
	case "standard.preview", "standard.save":
		delete(props, "exclude")
		props["select"] = fields{"type": "array", "minItems": 1, "maxItems": 1, "items": fields{"type": "string", "pattern": "^(site|id)=[^ ,*?]+$"}}
		props["params"] = fields{"type": "object", "minProperties": 1, "description": "显式指定的非敏感参数，如 servers 字符串数组。与 recommendation 二选一。"}
		props["recommendation"] = fields{"type": "string", "pattern": "^[a-f0-9]{64}$", "description": "同一快照、范围和样本条件下的建议摘要"}
		item.InputSchema["oneOf"] = []any{fields{"required": []string{"params"}}, fields{"required": []string{"recommendation"}}}
		if id == "standard.preview" {
			props["limit"] = fields{"type": "integer", "minimum": 1, "maximum": 100, "default": 20}
			props["revision"] = fields{"type": "string", "pattern": "^[0-9a-f]{64}$"}
		}
		if id == "standard.save" {
			props["name"] = fields{"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"}
			// A draft acknowledgement is never a device execution credential.
			delete(props, "confirm")
			item.InputSchema["required"] = []string{"snapshot", "check", "select", "confirmed_preview_sha256", "name"}
			props["confirmed_preview_sha256"] = fields{"type": "string", "pattern": "^[a-f0-9]{64}$", "description": "客户端沿用本轮试算的完整 preview_sha256。摘要仅绑定范围，保存须由用户另行明确确认"}
		}
	}
}

func declareSurvey(id string, props fields) {
	if surveyOptions(id) {
		props["quorum"] = fields{"type": "number", "exclusiveMinimum": 0, "maximum": 1, "default": 0.6}
		if samples, ok := props["min-samples"].(fields); ok {
			samples["minimum"], samples["default"] = 1, survey.DefaultMinSamples
		}
		if strings.HasPrefix(id, "survey") && id != "survey.draft" {
			props["draft"] = fields{"type": "boolean", "description": "内联返回 YAML 草案"}
		}
	}
}

func declareFormats(item *op.Operation, id string, props fields) {
	if id == "check.collect" || id == "report.collect" || id == "check.live" || id == "report.live" {
		props["export"] = fields{"type": "string", "enum": []string{"json", "xlsx", "matrix", "text", "table"}, "description": "以指定格式导出同次观测的结果"}
		item.InputSchema["not"] = fields{"required": []string{"export", "report-format"}}
	}
	if strings.HasPrefix(id, "check.") || strings.HasPrefix(id, "report.") || id == "check" || id == "report" {
		formats := []string{"json", "matrix", "text", "table"}
		key := "report-format"
		if strings.HasSuffix(id, ".export") {
			key = "format"
			formats = append(formats, "xlsx")
		}
		props[key] = fields{"type": "string", "enum": formats, "default": "json"}
	}
}
