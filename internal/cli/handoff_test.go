package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/issues"
)

func TestShiftHandoff(t *testing.T) {
	t.Parallel()
	f, _, id := newIssueVerification(t)
	second := f.importConfig(t, f.inv.All()[1], verifyGood)
	if code, _ := f.command(t, "check", "--offline", "--snapshot", second.ID, "--check", "clock.timezone", "--save", "evening"); code != ExitOK {
		t.Fatalf("evening save %d", code)
	}
	opts := []string{"issues", "handoff", "--before", "shift", "--after", "evening"}
	for _, view := range []struct {
		status   int
		proof    string
		verified int
		snapshot string
	}{
		{ExitFindings, "pending", 0, ""}, {ExitOK, "config_resolved", 1, second.ID},
	} {
		out := filepath.Join(t.TempDir(), "summary")
		args := append([]string{"--export", out}, opts...)
		if view.snapshot != "" {
			args = append(args, "--snapshot", view.snapshot)
		}
		code, raw := f.command(t, args...)
		var doc struct {
			Result struct {
				Summary struct {
					Pass     int `json:"observed_pass"`
					Verified int `json:"config_resolved"`
				}
				Rows []struct {
					Finding                  string `json:"finding_id"`
					Transition, Verification string
					Service                  string `json:"service_recovery"`
				}
			}
		}
		if code != view.status || json.Unmarshal(raw, &doc) != nil || doc.Result.Summary.Pass != 1 || doc.Result.Summary.Verified != view.verified || len(doc.Result.Rows) != 1 {
			t.Fatalf("shift=%d %.1600s", code, raw)
		}
		r := doc.Result.Rows[0]
		if r.Finding != id || r.Transition != "observed_pass" || r.Verification != view.proof || r.Service != "not_verified" {
			t.Fatalf("wrong claim: %+v", r)
		}
		for _, name := range []string{"summary.md", "manifest.json", "findings.jsonl", "gaps.jsonl", "verifications.jsonl"} {
			data, err := os.ReadFile(filepath.Join(out, name))
			if err != nil {
				t.Fatal(err)
			}
			for _, token := range []string{f.Home, f.inv.All()[1].Mgmt.String(), f.inv.All()[1].Name, "clock timezone BJ", "evening"} {
				if token != "" && bytes.Contains(data, []byte(token)) {
					t.Fatalf("%s disclosed identifying text", name)
				}
			}
		}
		if code, _ := f.command(t, args...); code == ExitOK {
			t.Fatal("overwrote a completed export")
		}
	}
}

func TestShiftScopeAndContinuation(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	dir := catalogRootForTest(f)
	doc, err := readReport(filepath.Join(dir, "shift"))
	if err != nil {
		t.Fatal(err)
	}
	// Retain the physical observation, but change report generation time and
	// add a private rule. The first is not independent evidence, the second
	// must be visible in scope even if it has no findings.
	doc.GeneratedAt = doc.GeneratedAt.Add(time.Hour)
	extra := doc.Checks[0]
	extra.ID = "text.local.private-facility"
	doc.Checks = append(doc.Checks, extra)
	saveCatalogTest(t, dir, "next", doc)
	args := []string{"issues", "handoff", "--before", "shift", "--after", "next", "--limit", "1"}
	code, raw := f.command(t, args...)
	var res struct{ Result shiftResult }
	if code != ExitIncomplete || json.Unmarshal(raw, &res) != nil || res.Result.Next != 1 || res.Result.Counts.Gaps < 1 || bytes.Contains(raw, []byte("private-facility")) {
		t.Fatalf("scope page %d %.700s", code, raw)
	}
	rev := res.Result.Revision
	code, raw = f.command(t, append(args, "--state", "scope")...)
	var scope struct{ Result shiftResult }
	if code != ExitIncomplete || json.Unmarshal(raw, &scope) != nil || len(scope.Result.Rows) != 1 || scope.Result.Rows[0].Reason != "rule_added" || bytes.Contains(raw, []byte("private-facility")) {
		t.Fatalf("rule scope %d %.600s", code, raw)
	}
	selector := scope.Result.Rows[0].Rule
	code, raw = f.command(t, append(args, "--check", selector, "--state", "scope")...)
	if code != ExitIncomplete || json.Unmarshal(raw, &scope) != nil || len(scope.Result.Rows) != 1 || scope.Result.Rows[0].Rule != selector || scope.Result.Scope.Coverage.Unpaired != 1 || bytes.Contains(raw, []byte("private-facility")) {
		t.Fatalf("opaque selector did not round trip: %d %.600s", code, raw)
	}
	for _, extra := range [][]string{
		{"--runtime-id", "runtime"}, {"--runtime-id", "", "--collection-id", "id"}, {"--runtime-id", "a/b", "--collection-id", "id"}, {"--state", "scope", "--severity", "high"}, {"--state", "gaps", "--severity", "critical"},
		{"--offset", "1"}, {"--revision", rev, "--offset", "1", "--state", "scope"},
		{"--select="}, {"--export="}, {"--live"}, {"--limit", "101"}, {"--check="},
		{"--snapshot", "NEW", "--collection-id", "batch"}, {"--state", "fixed"},
	} {
		if code, _ := f.command(t, append(args, extra...)...); code != ExitUsage {
			t.Fatalf("%q accepted: %d", extra, code)
		}
	}
	code, raw = f.command(t, append(args, "--offset", "1", "--revision", rev)...)
	var page struct{ Result shiftResult }
	if code != ExitIncomplete || json.Unmarshal(raw, &page) != nil || page.Result.Revision != rev || page.Result.Offset != 1 {
		t.Fatalf("continuation %d %.680s", code, raw)
	}
}

func TestShiftRetiredAndForeign(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	dir := catalogRootForTest(f)
	doc, err := readReport(filepath.Join(dir, "shift"))
	if err != nil {
		t.Fatal(err)
	}
	doc.Devices[0].Device.Name = "previous-switch"
	saveCatalogTest(t, dir, "retired", doc)
	args := []string{"issues", "handoff", "--before", "retired", "--after", "shift"}
	code, raw := f.command(t, args...)
	var res struct{ Result shiftResult }
	if code != ExitIncomplete || json.Unmarshal(raw, &res) != nil || res.Result.Scope.Unverified != 1 || res.Result.Counts.Resolved != 0 || bytes.Contains(raw, []byte("previous-switch")) {
		t.Fatalf("retired %d %.800s", code, raw)
	}
	doc.Environment = "elsewhere"
	saveCatalogTest(t, dir, "foreign", doc)
	args[3] = "foreign"
	if code, raw = f.command(t, args...); code == ExitOK || bytes.Contains(raw, []byte("previous-switch")) || bytes.Contains(raw, []byte("common_devices")) {
		t.Fatal("foreign report accepted")
	}
}

func TestShiftConflictAndWaiver(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"persistent", "policy_changed", "waived", "incomparable"} {
		var r shiftRow
		r.PriorOpen = true
		r.Open = state == "persistent"
		r.Transition = state
		r.Kind = "finding"
		r.attach(handoffProof{State: "config_resolved", ObservedAt: time.Now(), Evidence: "observed"}, true)
		var totals shiftCounts
		totals.add(&r)
		if r.Verification != "pending" || r.ObservedResult != "config_resolved" || totals.Resolved != 0 || totals.Pending != 1 || r.Next == "verify_runtime" || r.Conflict != r.Open {
			t.Fatalf("incorrect closure of %s", state)
		}
		if state == "waived" {
			s := shiftResult{Counts: totals, all: []shiftRow{r}}
			dir := filepath.Join(t.TempDir(), "summary")
			if err := s.export(t.Context(), dir); err != nil {
				t.Fatal(err)
			}
			body, err := os.ReadFile(filepath.Join(dir, "summary.md"))
			if err != nil || !bytes.Contains(body, []byte("核对豁免")) {
				t.Fatal("pending waiver lost in summary")
			}
		}
	}
}

func TestShiftRuntimeFollowup(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ rule, port, kind, operation string }{
		{"ntp.enabled", "", "direct", "netops.clock.check"},
		{"ntp.servers", "", "direct", "netops.clock.check"},
		{"ntp.auth", "", "manual", ""},
		{"clock.timezone", "", "manual", ""},
		{"nac.enabled", "", "manual", ""},
		{"nac.ports", "", "manual", ""},
		{"nac.ports", "Gi1/0/2", "direct", "netops.access.check"},
		{"iface.edge", "Gi1/0/2", "auxiliary", "netops.port.check"},
		{"iface.vlan1", "Gi1/0/2", "auxiliary", "netops.port.check"},
		{"iface.unknown", "Gi1/0/2", "manual", ""},
	} {
		var r shiftRow
		r.Device, r.Rule, r.Transition, r.PriorOpen = "KEY", tt.rule, "observed_pass", true
		r.attach(handoffProof{State: "config_resolved", ObservedAt: time.Now(), Evidence: "observed", port: tt.port}, true)
		if r.Review == nil || r.Review.Kind != tt.kind || r.Review.Operation != tt.operation || r.Review.command != "" || tt.operation != "" && len(r.Review.Inputs) != 2 {
			t.Fatalf("%s: unexpected runtime follow-up %+v", tt.rule, r.Review)
		}
	}
}

func TestShiftIncompleteVerification(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ state, next string }{
		{"object_missing", "review_scope"},
		{"not_applicable", "review_scope"},
		{"waived", "review_waiver"},
		{"policy_changed", "review_policy"},
		{"insufficient_evidence", "verify_after_evidence"},
	} {
		var row shiftRow
		row.Kind, row.Finding, row.PriorOpen, row.Transition = "finding", "id", true, "observed_pass"
		s := shiftResult{all: []shiftRow{row}}
		s.finish(map[string]handoffProof{"id": {State: tt.state}}, true)
		if s.status() != "partial" || s.Counts.Pending != 1 || s.all[0].Next != tt.next {
			t.Errorf("proof %s: status %q, pending %d, next %s", tt.state, s.status(), s.Counts.Pending, s.all[0].Next)
		}
	}
}

func TestShiftRuleGapDoesNotHideClock(t *testing.T) {
	t.Parallel()
	device := issues.ShiftDevice{Device: "key", Restriction: "file_mtime", Gaps: []issues.Gap{{Rule: "test", Code: "unsupported_rule"}}}
	var s shiftResult
	s.addGaps(device, "before")
	if len(s.all) != 2 || s.all[1].Reason != "before_file_mtime" || s.all[1].Next != "verify_before_evidence" {
		t.Fatalf("lost device-level restriction: %+v", s.all)
	}
	device.Restriction = "stale_evidence"
	device.Gaps = []issues.Gap{{Code: device.Restriction}}
	s.addGaps(device, "after")
	if len(s.all) != 3 {
		t.Fatal("duplicate device-level restriction")
	}
}

func TestShiftMissingConfigurationOnce(t *testing.T) {
	t.Parallel()
	device := issues.ShiftDevice{Device: "key", Restriction: "configuration_missing", Gaps: []issues.Gap{
		{Code: "evidence_incomplete", Next: "select_verified_configuration"},
	}}
	var s shiftResult
	s.addGaps(device, "after")
	if len(s.all) != 1 || s.all[0].Reason != "after_configuration_missing" {
		t.Fatalf("expected one specific device gap: %+v", s.all)
	}
	dir := filepath.Join(t.TempDir(), "export")
	if err := s.export(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	summary, err := os.ReadFile(filepath.Join(dir, "summary.md"))
	if err != nil || !bytes.Contains(summary, []byte("本班缺少运行配置")) {
		t.Fatal("missing actionable reason in summary")
	}
}

func TestShiftPassesWithChangedPolicy(t *testing.T) {
	t.Parallel()
	f, _, _ := newIssueVerification(t)
	dir := catalogRootForTest(f)
	host := f.inv.All()[1]
	for _, name := range []string{"one", "two"} {
		snapshot := f.importConfig(t, host, verifyGood)
		if code, _ := f.command(t, "check", "--offline", "--snapshot", snapshot.ID, "--check", "clock.timezone", "--save", name); code != ExitOK {
			t.Fatalf("saving %s: %d", name, code)
		}
	}
	args := []string{"issues", "handoff", "--before", "one", "--after", "two"}
	if code, raw := f.command(t, args...); code != ExitOK {
		t.Fatalf("matching pass %d %.900s", code, raw)
	}
	changed, err := readReport(filepath.Join(dir, "two"))
	if err != nil {
		t.Fatal(err)
	}
	changed.Devices[0].Layers = []string{"private-migration"}
	saveCatalogTest(t, dir, "other", changed)
	args[5] = "other"
	code, raw := f.command(t, append(args, "--state", "policy_changed")...)
	var doc struct{ Result shiftResult }
	if code != ExitIncomplete || json.Unmarshal(raw, &doc) != nil || doc.Result.Scope.Coverage.PolicyChanged != 1 || doc.Result.Scope.Coverage.Comparable != 0 || doc.Result.Total != 1 || doc.Result.Rows[0].Reason != "policy_changed" || bytes.Contains(raw, []byte("private-migration")) {
		t.Fatalf("policy drift hidden by empty issue list: %d %.1700s", code, raw)
	}
}
