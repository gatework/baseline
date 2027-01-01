package operator

import (
	"reflect"
	"strings"
	"testing"
)

func TestPendingContinuationKeepsReason(t *testing.T) {
	t.Parallel()
	ref := strings.Repeat("a", 64)
	doc := fields{"result": fields{"pending_changes": fields{"group_ref": ref, "next_offset": 4}}}
	var c invocation
	c.environment = "lab"
	args := fields{"pending": true, "reason": "manual_pending", "since": "2026-12-01", "until": "2026-12-05", "limit": 2,
		"select": []string{"site=lab"}, "exclude": []string{"id=excluded"}}
	c.statusActions(doc, args)
	args["group_ref"], args["environment"], args["offset"] = ref, "lab", 4
	if !reflect.DeepEqual(doc["next_actions"], []fields{{"operation": "baseline.status", "arguments": args}}) {
		t.Fatal(doc["next_actions"])
	}
}
