package operator

import (
	"context"
	"encoding/json"
	"path/filepath"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/artifact"
)

func declareFindingScope(item *op.Operation, props fields) {
	digest := fields{"type": "string", "pattern": "^[a-f0-9]{64}$"}
	props["report_ref"] = digest
	props["scope_sha256"] = digest
	props["finding_ids"] = fields{"type": "array", "minItems": 1, "maxItems": 1000, "uniqueItems": true,
		"items": digest, "description": "明确确认所有必要的完整问题 ID，来自同一份正式报告"}
	item.InputSchema["not"] = fields{"required": []string{"report", "report_ref"}}
	item.InputSchema["dependentRequired"] = fields{"finding_ids": []string{"scope_sha256"}, "scope_sha256": []string{"finding_ids"}, "report_ref": []string{"finding_ids"}}
}

// Stage a named report under its original manifest reference. A concurrent
// replacement must not widen the selection between lookup and staging.
func (c *invocation) findingScope(ctx context.Context, args fields) error {
	if c.id != "change.plan" {
		return nil
	}
	raw, hasIDs := args["finding_ids"]
	ref, byRef := args["report_ref"]
	scope, byScope := args["scope_sha256"]
	if !hasIDs {
		if byScope || byRef {
			return op.ErrArguments
		}
		return nil
	}
	if !byScope || byRef == (args["report"] != nil) {
		return op.ErrArguments
	}
	var ids []string
	buf, err := json.Marshal(raw)
	if err != nil || json.Unmarshal(buf, &ids) != nil || len(ids) == 0 || len(ids) > 1000 {
		return op.ErrArguments
	}
	for _, id := range ids {
		if !evidence.Digest(id).Valid() {
			return op.ErrArguments
		}
		c.flags = append(c.flags, "--finding-id="+id)
	}
	delete(args, "finding_ids")
	if byScope {
		guard, _ := scope.(string)
		if !evidence.Digest(guard).Valid() {
			return op.ErrArguments
		}
		c.flags = append(c.flags, "--scope-sha256="+guard)
		delete(args, "scope_sha256")
	}
	if !byRef {
		return nil
	}
	key, _ := ref.(string)
	name, _, err := cli.ResolveReportRef(ctx, c.artifacts, key)
	if err != nil {
		return op.ErrArguments
	}
	path, err := c.files.Stage(ctx, name, artifact.DirectoryOnly)
	if err != nil {
		return err
	}
	if err := cli.VerifyReportRef(ctx, filepath.Dir(path), filepath.Base(path), key); err != nil {
		return op.ErrArguments
	}
	c.flags = append(c.flags, "--report="+path)
	delete(args, "report_ref")
	return nil
}
