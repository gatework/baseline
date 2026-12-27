package operator

import (
	"cmp"
	"context"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	op "github.com/gatework/netops/v2/operator"
)

func handoff(s scope, id string, item *op.Operation, props fields) {
	switch id {
	case "change.apply":
		props["reference"] = fields{"type": "string", "pattern": "^[a-f0-9]{64}$", "x-gatework-cli-placeholder": "PLAN_ID"}
		item.Route = []string{"baseline", "change", "--apply", "PLAN_ID", "--confirm", "PLAN_ID", "--ticket", "TICKET_ID"}
		if s.bound {
			item.InputSchema["required"] = []string{"reference"}
			item.Route = append(item.Route, "--environment", cmp.Or(s.environment, "default"))
		}
	case "settings.import":
		item.Route = []string{"baseline", "settings", "import"}
		props["file"] = fields{"type": "string", "pattern": filePattern, "x-gatework-cli-placeholder": "FILE", "description": "在当前环境工件目录中执行交接命令，FILE 为相对路径。"}
		props["replace"] = fields{"type": "boolean", "x-gatework-cli-flag": "replace"}
		if s.bound {
			item.InputSchema["required"] = []string{"file"}
			item.Route = append(item.Route, "--environment", cmp.Or(s.environment, "default"))
		}
		item.Route = append(item.Route, "--", "FILE")
	}
	if !s.bound {
		props["environment"] = fields{"type": "string", "pattern": "^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$", "x-gatework-cli-flag": "environment"}
	}
	item.Usage = strings.Join(item.Route, " ")
	task := *item
	item.Invoke = func(ctx context.Context, in fields) (fields, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		required, _ := task.InputSchema["required"].([]string)
		for _, name := range required {
			if in[name] == nil {
				return invalid(id), nil
			}
		}
		return taskHandoff(id, task, props, in), nil
	}
}

func taskHandoff(id string, task op.Operation, props, args fields) fields {
	route := slices.Clone(task.Route)
	var flags []string
	for _, k := range slices.Sorted(maps.Keys(args)) {
		f, ok := props[k].(fields)
		if !ok {
			return invalid(id)
		}
		switch k {
		case "reference", "file", "environment":
			s, ok := args[k].(string)
			if !ok {
				return invalid(id)
			}
			pattern, _ := f["pattern"].(string)
			if valid, err := regexp.MatchString(pattern, s); err != nil || !valid {
				return invalid(id)
			}
			if k == "environment" {
				flags = append(flags, "--environment="+s)
				continue
			}
			marker, _ := f["x-gatework-cli-placeholder"].(string)
			for i, word := range route {
				if word == marker && (i == 0 || route[i-1] != "--environment") {
					route[i] = s
				}
			}
		case "replace":
			v, ok := args[k].(bool)
			if !ok {
				return invalid(id)
			}
			flags = append(flags, "--replace="+strconv.FormatBool(v))
		}
	}
	i := slices.Index(route, "--")
	if i < 0 {
		i = len(route)
	}
	task.Route = slices.Insert(route, i, flags...)
	task.Usage = handoffUsage(task.Route)
	return op.Handoff(task)
}

var safeWord = regexp.MustCompile(`^[a-zA-Z0-9_@%+=:,./-]+$`)

func handoffUsage(route []string) string {
	words := slices.Clone(route)
	for i, s := range words {
		if !safeWord.MatchString(s) {
			words[i] = "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
		}
	}
	return strings.Join(words, " ")

}
