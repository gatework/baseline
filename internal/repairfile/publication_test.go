package repairfile

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline/remediate"
)

func fixturePlan(t *testing.T) remediate.Plan {
	t.Helper()
	plan := remediate.Plan{Schema: remediate.PlanSchema, Environment: "lab"}
	body, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	plan.Digest = string(evidence.DigestOf(body))
	return plan
}

func TestPublicationResume(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"protect", "index", "issue", "export"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			ctx, plan := t.Context(), fixturePlan(t)
			pub := Publisher{State: t.TempDir(), Actor: "owner"}
			dir := filepath.Join(t.TempDir(), "review")
			fail := func(context.Context, remediate.Plan) error { return errors.New("interrupted") }
			var obstruction string
			switch stage {
			case "protect":
				pub.Protect = fail
			case "index":
				pub.Index = fail
			case "issue":
				obstruction = filepath.Join(pub.State, "issued")
			case "export":
				obstruction = dir
			}
			if obstruction != "" {
				if err := os.WriteFile(obstruction, []byte("unrelated"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := pub.Publish(ctx, plan, dir, true)
			if err == nil || got.Stage != stage || got.Completed || !got.Resumable || got.Exported || got.Issued != (stage == "export") {
				t.Fatalf("partial publication %+v: %v", got, err)
			}
			if _, err := ByDigest(ctx, pub.State, plan.Digest); (err == nil) != got.Issued {
				t.Fatal("a staged plan was visible before issuance")
			}
			if (Issued(ctx, pub.State, plan.Digest) == nil) != got.Issued {
				t.Fatal("issuance status differs from receipt")
			}
			if obstruction != "" {
				if err := os.Remove(obstruction); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("premature export: %v", err)
			}
			other := pub
			other.Actor = "someone-else"
			if _, _, err := other.Staged(ctx, plan.Digest, plan.Environment); err == nil {
				t.Fatal("wrong actor")
			}
			if _, _, err := pub.Staged(ctx, plan.Digest, "other"); err == nil {
				t.Fatal("wrong environment")
			}
			staged, unbound, err := pub.Staged(ctx, plan.Digest, plan.Environment)
			if err != nil || staged.Digest != plan.Digest || !unbound {
				t.Fatal("missing staging record", err)
			}
			pub.Protect, pub.Index = nil, nil
			got, err = pub.Publish(ctx, staged, dir, unbound)
			if err != nil || got.Stage != "complete" || !got.Completed || !got.Exported || !got.Issued || got.Resumable {
				t.Fatalf("resumed publication %+v: %v", got, err)
			}
			if err := Issued(ctx, pub.State, plan.Digest); err != nil {
				t.Fatal(err)
			}
			if saved, err := Load(ctx, dir); err != nil || saved.Digest != plan.Digest {
				t.Fatalf("export mismatch: %v", err)
			}
		})
	}
}

func TestResumeRequiresBoundPrivateManifest(t *testing.T) {
	t.Parallel()
	ctx, plan := t.Context(), fixturePlan(t)
	pub := Publisher{State: t.TempDir()}
	if _, err := pub.Publish(ctx, plan, "", false); err != nil {
		t.Fatal(err)
	}
	pub.Actor = "local"
	if _, _, err := pub.Staged(ctx, plan.Digest, plan.Environment); err == nil {
		t.Fatal("missing actor receipt")
	}
	if _, err := pub.Publish(ctx, plan, "", false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pub.State, "plans", plan.Digest, "plan.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pub.Staged(ctx, plan.Digest, plan.Environment); err == nil {
		t.Fatal("changed private plan")
	}
}
