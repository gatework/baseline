package cli

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/baseline/internal/deploy"
)

func TestIncompleteRepairIndexAndOutputAfterCancellation(t *testing.T) {
	t.Parallel()
	a := app{env: Env{Home: t.TempDir()}, json: true}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetContext(ctx)
	report := deploy.Report{
		Operation: "apply", Plan: string(evidence.DigestString("plan")), Run: "0123456789abcdef0123456789abcdef",
		Status: "incomplete", Failure: failure.CodeStorage,
	}
	fault := errors.New("sync failed")
	err := a.finishRepair(cmd, "lab", report, failure.Wrap(failure.CodeStorage, "report", fault))
	if !errors.Is(err, fault) {
		t.Fatalf("lost storage error: %v", err)
	}
	var doc struct{ Result deploy.Report }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Result.Status != "incomplete" ||
		doc.Result.Failure != failure.CodeStorage || doc.Result.Run != report.Run {
		t.Fatalf("unexpected output: %s, %v", out.String(), err)
	}
	path, err := environment.Path(a.runtimeEnv().DataRoot(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	var status string
	err = environment.Read(t.Context(), path, func(db *sql.DB) error {
		return db.QueryRowContext(t.Context(), "SELECT status FROM attempts WHERE attempt_id=? AND plan_id=?", report.Run, report.Plan).Scan(&status)
	})
	if err != nil || status != "incomplete" {
		t.Fatalf("indexed %q, %v", status, err)
	}
}
