package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/baseline/report"
)

func TestNamedCheckTransfersOnlyPublishedHolds(t *testing.T) {
	t.Parallel()
	a, path, r := reportRetentionFixture(t)
	a.json = true
	cmd := reportCommand(t.Context())
	cmd.Use = "check"
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	root := t.TempDir()
	opt := checkOptions{format: "json", save: "morning", bundle: filepath.Join(root, "morning")}
	check := checkResult{Report: r}
	if err := a.publishCheck(cmd, opt, &check); err != nil {
		t.Fatal(err)
	}
	if holds := reportHolds(t, path); len(holds) != 2 || holds[0].Kind != "baseline-report-pending" {
		t.Fatalf("missing temporary references: %+v", holds)
	}
	if err := a.writeCheck(cmd, opt, check); err != nil {
		t.Fatal(err)
	}
	assertReportOwner(t, path, check.ReportID)
	var doc struct{ Result saveReceipt }
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil || doc.Result.ReportID != check.ReportID || !doc.Result.Manifest.Valid() {
		t.Fatalf("missing saved owner: %v %s", err, &stdout)
	}

	// Simulate a concurrent writer claiming this name after the initial check.
	stdout.Reset()
	again := checkResult{Report: r}
	if err := a.publishCheck(cmd, opt, &again); err != nil {
		t.Fatal(err)
	}
	if err := a.writeCheck(cmd, opt, again); err == nil || stdout.Len() != 0 {
		t.Fatal("duplicate report returned a receipt")
	}
	assertReportOwner(t, path, check.ReportID)

	// The report may not become visible if its evidence could not be protected.
	opt.save, opt.bundle = "evening", filepath.Join(root, "evening")
	orphan := checkResult{Report: r}
	orphan.Devices[0].Source.BatchID = "missing"
	if err := a.publishCheck(cmd, opt, &orphan); err == nil {
		t.Fatal("missing batch was accepted")
	}
	if _, err := os.Lstat(opt.bundle); !errors.Is(err, os.ErrNotExist) || stdout.Len() != 0 {
		t.Fatalf("unprotected report published: %v", err)
	}
	assertReportOwner(t, path, check.ReportID)
}

func TestNamedCheckBindsInventoryBeforePublication(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	f.OperatorEnvironment = ""
	a := &app{env: f.Env}
	a.read.Environment = f.profile.Name
	d := f.inv.All()[0]
	r := report.Report{
		Environment: f.profile.Name, PolicyBasis: policyFormal,
		Devices: []report.Device{{Device: d, Source: report.Source{Environment: f.profile.Name}}},
	}
	ctx := t.Context()
	dir, ref, err := a.namedReport(f.profile.Name, "shift")
	if err != nil || ref != "shift" || dir != filepath.Join(a.runtimeEnv().EnvironmentDir(f.profile.Name), "artifacts") {
		t.Fatalf("wrong named reference: %v %q %q", err, dir, ref)
	}
	r.Environment = "other"
	if _, err := a.saveDestination(ctx, ref, r); err == nil {
		t.Fatal("report with a different environment accepted")
	}
	r.Environment = f.profile.Name
	r.Devices[0].Device.ID = "changed"
	if _, err := a.saveDestination(ctx, ref, r); err == nil {
		t.Fatal("unbound device accepted")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read or invalid save changed artifact root: %v", err)
	}
	r.Devices[0].Device = d
	dest, err := a.saveDestination(ctx, ref, r)
	if err != nil || dest != filepath.Join(dir, ref) {
		t.Fatalf("invalid destination: %q %v", dest, err)
	}
	if err := os.WriteFile(dest, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.saveDestination(ctx, ref, r); err == nil {
		t.Fatal("existing file would be overwritten")
	}
}
