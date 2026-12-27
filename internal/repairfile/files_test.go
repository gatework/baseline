package repairfile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline/remediate"
)

func TestStrictTargets(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "targets.json")
	for _, input := range []string{`null`, `{}{}`, `{"sw":{},"sw":{}}`, `{"sw":{"a":{"new":true}}}`, `{}` + strings.Repeat(" ", maxTargets)} {
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Targets(path); err == nil {
			t.Fatalf("unexpected success with %d bytes", len(input))
		}
	}
	if err := os.WriteFile(path, []byte(`{"sw":{"service.telnet":{"approved":true}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if v, err := Targets(path); err != nil || !v["sw"]["service.telnet"].Approved {
		t.Fatalf("valid targets rejected %v: %v", v, err)
	}
}

func TestPlanLoadAndDuplicateField(t *testing.T) {
	t.Parallel()
	for _, schema := range []int{1, 2, remediate.PlanSchema} {
		p := remediate.Plan{Schema: schema}
		body, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		p.Digest = string(evidence.DigestOf(body))
		dir, state := filepath.Join(t.TempDir(), "review"), t.TempDir()
		if err := Write(t.Context(), dir, state, p); err != nil {
			t.Fatal(err)
		}
		if _, err := ByDigest(t.Context(), state, p.Digest); err != nil {
			t.Fatal(err)
		}
		body, err = json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		body = append([]byte(`{"schema":0,`), body[1:]...)
		if err := os.WriteFile(filepath.Join(dir, "plan.json"), body, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(t.Context(), dir); err == nil {
			t.Fatal("duplicate plan member accepted")
		}
	}
}
