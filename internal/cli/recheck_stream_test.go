package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"
)

func TestRecheckValidatesRulesBeforeFiltering(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	host := f.inv.All()[1]
	set := f.importConfig(t, host, "sysname core\n#\n clock timezone BJ add 07:00:00\n#\nreturn\n")
	const rule = "clock.timezone"
	code, data := f.command(t, "report", "--offline", "--snapshot", set.ID, "--check", rule)
	var doc struct{ Result report.Report }
	if code != 0 && code != ExitFindings || json.Unmarshal(data, &doc) != nil || doc.Result.PolicyBasis != policyFormal || len(doc.Result.Devices) != 1 || len(doc.Result.Devices[0].Results) != 1 {
		t.Fatalf("cannot generate formal report: %d %.500s", code, data)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	check := func(body []byte, want int) {
		t.Helper()
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		for _, filter := range [][]string{nil, {"--check", rule}} {
			args := append([]string{"recheck", "--offline", "--snapshot", set.ID, "--report", path}, filter...)
			code, out := f.command(t, args...)
			if code != want || want == ExitFindings && !bytes.Contains(out, []byte("still_open")) || want == ExitIncomplete && !bytes.Contains(out, []byte("report_check_missing")) {
				t.Fatalf("filter=%v, exit=%d, output=%.450s", filter, code, out)
			}
		}
	}
	check(data, ExitFindings)
	bad := bytes.Replace(data, []byte(`"finding":{"rule":"clock.timezone"`), []byte(`"finding":{"rule":"undeclared"`), 1)
	if bytes.Equal(bad, data) {
		t.Fatal("fixture lacks timezone finding")
	}
	check(bad, ExitIncomplete)
}

func TestRecheckUnselectedAndWaivedReferences(t *testing.T) {
	t.Parallel()
	sel, err := device.ParseSelector("id=a")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ id, waiver string }{{"b", ""}, {"b", `,"waiver":{}`}} {
		body := fmt.Sprintf(`{"schema":"gatework.operation.v2","operation":"baseline.check","result_version":1,"status":"ok","result":{"schema_version":6,"devices":[{"device":{"id":"a"}},{"device":{"id":"%s"},"results":[{"finding":{"rule":"undeclared"}%s}]}],"checks":[{"id":"clock.timezone"}]}}`, tc.id, tc.waiver)
		for _, selection := range []device.Selector{{}, sel} {
			_, err := decodeRecheckReport(t.Context(), strings.NewReader(body), selection, nil, &reportBinding{})
			if issue, ok := term.IssueOf(err); !ok || issue.Code != "report_check_missing" {
				t.Fatal("malformed report accepted", err)
			}
		}
	}
}

func TestVisitAssessmentValidatesWholeStream(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	hosts := f.inv.All()
	dir := t.TempDir()
	checks := []report.Check{{ID: "clock.timezone", Severity: assess.SeverityLow}}
	r := report.NewWithChecks(time.Now(), checks, nil)
	r.PolicyBasis, r.Environment = policyFormal, "lab"
	for _, d := range hosts {
		r.Devices = append(r.Devices, report.Device{Device: d, Source: report.Source{Environment: "lab"}})
	}
	if _, err := publishBundle(t.Context(), filepath.Join(dir, "audit"), r, "partial"); err != nil {
		t.Fatal(err)
	}
	devices, err := json.Marshal(r.Devices)
	if err != nil {
		t.Fatal(err)
	}
	late := fmt.Sprintf(`{"schema":"gatework.operation.v2","operation":"baseline.report","result_version":1,"status":"partial","result":{"environment":"lab","policy_basis":"formal","schema_version":6,"devices":%s,"checks":[{"id":"clock.timezone"}]}}`, devices)
	if err := os.WriteFile(filepath.Join(dir, "late.json"), []byte(late), 0600); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"audit", "late.json"} {
		var got []string
		out, err := VisitAssessment(t.Context(), dir, ref, "lab", f.inv, func(row report.Device, c []report.Check) error {
			if len(c) != 1 || c[0].ID != checks[0].ID {
				return errors.New("checks unavailable")
			}
			got = append(got, row.Device.ID)
			return nil
		})
		if err != nil || !out.Partial || !out.Digest.Valid() || len(out.Report.Devices) != 0 || len(out.Report.Checks) != 1 || !slices.Equal(got, []string{"a", "b"}) {
			t.Fatalf("%s: %v %+v %v", ref, err, out, got)
		}
		normal, err := ReadAssessment(t.Context(), dir, ref, "lab", "", f.inv)
		if err != nil || normal.Digest != out.Digest || len(normal.Report.Devices) != 2 {
			t.Fatalf("digest mismatch %s: %v", ref, err)
		}
		stop := errors.New("stop projection")
		if _, err = VisitAssessment(t.Context(), dir, ref, "lab", f.inv, func(report.Device, []report.Check) error { return stop }); !errors.Is(err, stop) {
			t.Fatalf("lost visitor failure %v", err)
		}
		sel, err := device.ParseSelector("id=b")
		if err != nil {
			t.Fatal(err)
		}
		selected, err := (&app{env: f.Env}).selectedReport(t.Context(), filepath.Join(dir, ref), true, sel.Match)
		if err != nil || len(selected.Devices) != 1 || selected.Devices[0].Device.ID != "b" {
			t.Fatalf("selected report %v: %+v", err, selected)
		}
	}
}

func TestReceiptBundleStablePages(t *testing.T) {
	t.Parallel()
	sink := newReceiptSink(3, (&app{}).scratchDir)
	defer sink.close()
	states := []string{"config_resolved", "still_open", "insufficient_evidence"}
	for _, i := range []int{2, 0, 1} {
		row := remediate.RecheckReceipt{Device: fmt.Sprint(i), Rule: "clock.timezone", State: states[i]}
		if err := sink.put(t.Context(), i, []remediate.RecheckReceipt{row}); err != nil {
			t.Fatal(err)
		}
	}
	folder := filepath.Join(t.TempDir(), "receipts")
	saved, err := sink.publish(t.Context(), folder)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sink.publish(t.Context(), folder); err == nil {
		t.Fatal("overwrote receipts")
	}
	f := newBoundFixture(t)
	f.OperatorEnvironment = ""
	read := func(offset int, revision string) (int, []byte) {
		return f.command(t, "recheck", "--offline", "--receipts", folder, "--offset", fmt.Sprint(offset), "--revision", revision, "--limit", "1")
	}
	for i, state := range states {
		code, raw := read(i, string(saved.Manifest))
		var doc struct{ Result receiptPage }
		if code != ExitIncomplete || json.Unmarshal(raw, &doc) != nil || len(doc.Result.Rows) != 1 || doc.Result.Revision != saved.Manifest || doc.Result.Summary != saved.Summary || doc.Result.Offset != i || doc.Result.Next != (i+1)%len(states) {
			t.Fatalf("offset %d: exit %d, %.400s", i, code, raw)
		}
		var row remediate.RecheckReceipt
		if json.Unmarshal(doc.Result.Rows[0], &row) != nil || row.State != state || row.Device != fmt.Sprint(i) {
			t.Fatal(row)
		}
	}
	if code, raw := read(1, string(evidence.DigestString("another"))); code == 0 || !bytes.Contains(raw, []byte("revision_changed")) {
		t.Fatalf("wrong revision: %d %.400s", code, raw)
	}
	if err := os.WriteFile(filepath.Join(folder, receiptPartName(0)), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, raw := read(0, string(saved.Manifest)); !bytes.Contains(raw, []byte("invalid_report_part")) {
		t.Fatalf("damaged page %.400s", raw)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	target := filepath.Join(t.TempDir(), "cancelled")
	if _, err := sink.publish(ctx, target); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published cancelled bundle")
	}
}

func TestReceiptFlagsAreLocalOnly(t *testing.T) {
	t.Parallel()
	command, _, err := OperatorCommands().Find([]string{"recheck"})
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"bundle", "receipts", "offset", "revision", "limit"} {
		if command.Flags().Lookup(flag) != nil {
			t.Fatalf("linked recheck exposes --%s", flag)
		}
	}
}

func TestReceiptScratchDirectory(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	a := &app{env: Env{OperatorEnvironment: "lab", Environ: map[string]string{
		"GATEWORK_HOME": home, "GATEWORK_ENVIRONMENT": "other",
	}}}
	want := filepath.Join(home, "environments", "lab", "run", "baseline", "tmp")
	sink := newReceiptSink(1, a.scratchDir)
	t.Cleanup(sink.close)
	if err := sink.append(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(want); !errors.Is(err, os.ErrNotExist) || sink.file != nil {
		t.Fatalf("inline receipts created scratch storage: %v", err)
	}
	if err := sink.append([]byte("x")); err != nil {
		t.Fatal(err)
	}
	path := sink.file.Name()
	info, err := sink.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != want || info.Mode().Perm() != 0600 || info.Size() != (1<<20)+1 {
		t.Fatalf("unexpected spill %q %v %d", path, info.Mode(), info.Size())
	}
	sink.close()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scratch file remained: %v", err)
	}
}

func TestReceiptScratchFailsClosed(t *testing.T) {
	t.Parallel()
	home, other := t.TempDir(), t.TempDir()
	a := &app{env: Env{Environ: map[string]string{"GATEWORK_HOME": home, "GATEWORK_ENVIRONMENT": "lab"}}}
	if err := os.Symlink(other, filepath.Join(home, "environments")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lab", "../invalid"} {
		a.read.Environment = name
		sink := newReceiptSink(1, a.scratchDir)
		t.Cleanup(sink.close)
		if err := sink.append(make([]byte, (1<<20)+1)); err == nil || sink.file != nil {
			t.Fatalf("unexpected spill in %q: %v", name, err)
		}
	}
	if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
		t.Fatalf("wrote outside environment: %v %v", entries, err)
	}
}

func TestLinkedOversizeRecheckGuidance(t *testing.T) {
	t.Parallel()
	cmd, _, err := OperatorCommands().Find([]string{"recheck"})
	if err != nil {
		t.Fatal(err)
	}
	cmd.SetContext(t.Context())
	for _, env := range []Env{{linked: true}, {OperatorEnvironment: "lab"}} {
		a := app{env: env, json: true}
		err := a.deliverReceipts(cmd, &receiptSink{size: inlineReceipts + 1}, "")
		if issue, ok := term.IssueOf(err); !ok || issue.Code != "limit_exceeded" || issue.Reason != "narrow_check_or_use_local_bundle" || !errors.Is(err, term.ErrResultLimit) {
			t.Fatalf("unactionable failure: %+v %v", issue, err)
		}
	}
}

func TestReportOutcomesValidatedBeforeProjection(t *testing.T) {
	t.Parallel()
	sel, err := device.ParseSelector("id=a")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, second string
		invalid      bool
	}{
		{"extra", "unselected", false},
		{"duplicate", "clock.timezone", true},
		{"missing_id", "", true},
	} {
		body := fmt.Sprintf(`{"schema":"gatework.operation.v2","operation":"baseline.report","result_version":1,"status":"ok","result":{"schema_version":6,"devices":[{"device":{"id":"a"}},{"device":{"id":"b"},"rules":[{"rule":"clock.timezone","state":"disabled"},{"rule":"%s","state":"ran"}]}],"checks":[{"id":"clock.timezone"}]}}`, tc.second)
		_, full := decodeReport(t.Context(), strings.NewReader(body), &reportBinding{})
		_, selected := decodeSelected(t.Context(), strings.NewReader(body), maxReportBytes, &reportBinding{}, sel.Match)
		_, recheck := decodeRecheckReport(t.Context(), strings.NewReader(body), sel, nil, &reportBinding{})
		for name, got := range map[string]error{"full": full, "selected": selected, "recheck": recheck} {
			issue, ok := term.IssueOf(got)
			if tc.invalid && (!ok || issue.Code != "invalid_report_rules") || !tc.invalid && got != nil {
				t.Errorf("%s/%s: %v", tc.name, name, got)
			}
		}
	}
}

func TestReportReadsHonorCancellationAtBothBoundaries(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const data = `{"schema":"gatework.operation.v2","operation":"baseline.report","result_version":1,"status":"ok","result":{"schema_version":6,"checks":[{"id":"ntp.servers"}],"devices":[{"device":{"id":"a"}}]}}`
	path := filepath.Join(dir, "report.json")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := openReportContext(ctx, path, &reportBinding{}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled report: %v", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	p := reportProjection{visit: func(report.Device, []report.Check) error { cancel(); return nil }}
	if _, err := p.decode(ctx, strings.NewReader(data), maxReportBytes, &reportBinding{}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled final visit: %v", err)
	}
}
