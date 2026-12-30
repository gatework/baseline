package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/report"
)

const (
	verifyBad  = "sysname core\n#\n clock timezone BJ add 07:00:00\n#\nreturn\n"
	verifyGood = "sysname core\n#\n clock timezone BJ add 08:00:00\n#\nreturn\n"
)

func newIssueVerification(t *testing.T) (f boundFixture, original, finding string) {
	t.Helper()
	f = newBoundFixture(t)
	f.OperatorEnvironment = ""
	f.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	first := f.importConfig(t, f.inv.All()[1], verifyBad)
	code, raw := f.command(t, "check", "--offline", "--snapshot", first.ID, "--check", "clock.timezone", "--save", "shift")
	if code != ExitOK {
		t.Fatalf("save: %d %.600s", code, raw)
	}
	code, raw = f.command(t, "issues", "list", "--from", "shift")
	var doc struct{ Result issueResult }
	if code != ExitFindings || json.Unmarshal(raw, &doc) != nil || len(doc.Result.Rows) != 1 || len(doc.Result.Rows[0].Finding) != 64 {
		t.Fatalf("saved finding: %d %.600s", code, raw)
	}
	return f, first.ID, doc.Result.Rows[0].Finding
}

func verifyReceipt(t *testing.T, f boundFixture, id string, want int, state string, args ...string) *issueVerification {
	t.Helper()
	code, raw := f.command(t, append([]string{"issues", "recheck", id[:12]}, args...)...)
	var doc struct {
		Status   string
		Evidence []string
		Result   issueReceipt
	}
	if code != want || json.Unmarshal(raw, &doc) != nil || doc.Result.Verification == nil {
		t.Fatalf("verify: want %s, got %d %.850s", state, code, raw)
	}
	row := doc.Result.Verification
	if !doc.Result.Original.Open || doc.Result.Original.Finding != id || doc.Result.Partial != (want == ExitIncomplete) || bytes.Contains(raw, []byte(`"summary":`)) {
		t.Fatal("original finding and receipt must have separate dispositions")
	}
	if want == ExitOK && (row.NewRef == "" || !slices.Contains(doc.Evidence, row.NewRef)) {
		t.Fatal("missing new evidence reference")
	}
	wantStatus := map[int]string{ExitOK: "ok", ExitIncomplete: "partial", ExitFindings: "findings"}[want]
	if doc.Status != wantStatus || row.Finding != id || row.State != state || row.Service != "not_verified" {
		t.Fatalf("verify: want %s, got %s %+v", state, doc.Status, row)
	}
	if bytes.Contains(raw, []byte(f.Home)) || bytes.Contains(raw, []byte("clock timezone BJ")) {
		t.Fatal("recheck returned local paths or configuration")
	}
	return row
}

func TestIssueVerifySaved(t *testing.T) {
	t.Parallel()
	f, first, finding := newIssueVerification(t)
	host := f.inv.All()[1]
	second := f.importConfig(t, host, verifyGood)
	batch := originalCollection(t, f, host, verifyGood, time.Now().UTC())
	for _, tt := range []struct {
		flag, id string
	}{
		{"--snapshot", second.ID},
		{"--collection-id", batch},
	} {
		t.Run(tt.flag, func(t *testing.T) {
			t.Parallel()
			row := verifyReceipt(t, f, finding, ExitOK, "config_resolved", "--from", "shift", tt.flag, tt.id)
			if row.Before.TimeBasis != report.TimeObservation || row.After.TimeBasis != report.TimeObservation || !row.After.ObservedAt.After(row.Before.ObservedAt) {
				t.Fatalf("verified without independent evidence: %+v", row)
			}
			if string(row.Before.Snapshot) != first || (tt.flag == "--snapshot" && string(row.After.Snapshot) != second.ID) || (tt.flag == "--collection-id" && row.After.CollectionID != batch) {
				t.Fatalf("receipt did not bind the selected observations: %+v", row)
			}
		})
	}
	verifyReceipt(t, f, finding, ExitFindings, "still_open", "--from", "shift", "--snapshot", first)
	other := f.importConfig(t, f.inv.All()[0], "hostname leaf\n!\n")
	code, raw := f.command(t, "issues", "recheck", finding, "--from", "shift", "--snapshot", other.ID)
	if code != ExitIncomplete || !json.Valid(raw) || bytes.Contains(raw, []byte("config_resolved")) || bytes.Contains(raw, []byte(f.Home)) {
		t.Fatalf("wrong device: %d %.600s", code, raw)
	}
}

func TestIssueVerifyLocalReportClock(t *testing.T) {
	t.Parallel()
	f, first, finding := newIssueVerification(t)
	code, raw := f.command(t, "report", "--offline", "--snapshot", first, "--check", "clock.timezone")
	var doc struct {
		Schema        string        `json:"schema"`
		Operation     string        `json:"operation"`
		Status        string        `json:"status"`
		ResultVersion int           `json:"result_version"`
		Result        report.Report `json:"result"`
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Result.Devices) != 1 {
		t.Fatalf("original report: %d %.600s", code, raw)
	}
	second := f.importConfig(t, f.inv.All()[1], verifyGood)
	for _, tt := range []struct {
		name          string
		basis         report.TimeBasis
		want          int
		state, reason string
	}{
		{"v6 restorable", "", ExitOK, "config_resolved", ""},
		{"file time", report.TimeFile, ExitIncomplete, "insufficient_evidence", "observation_time_unverified"},
	} {
		doc.Result.Devices[0].Source.TimeBasis = tt.basis
		body, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "original.json")
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			row := verifyReceipt(t, f, finding, tt.want, tt.state, "--report", path, "--snapshot", second.ID)
			if row.Reason != tt.reason {
				t.Fatalf("unexpected reason: %+v", row)
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(body, after) {
				t.Fatal("recheck changed the source report")
			}
		})
	}
}

func TestIssueVerifyNewWaiver(t *testing.T) {
	t.Parallel()
	f, _, finding := newIssueVerification(t)
	second := f.importConfig(t, f.inv.All()[1], verifyBad)
	path := filepath.Join(t.TempDir(), "waiver.yml")
	const settings = `policy:
  layers:
    - name: default
  waivers:
    - {id: W1, scope: ["core"], checks: [clock.timezone], reason: lab, owner: ops, expires: 2099-01-01}
`
	if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	// A newly applicable waiver changes the policy fingerprint. An exception
	// does not establish that the original configuration has been fixed.
	row := verifyReceipt(t, f, finding, ExitIncomplete, "policy_changed", "--from", "shift", "--snapshot", second.ID, "--settings", path)
	if row.Reason != "effective_policy_changed" || row.Before.PolicyDigest == row.After.PolicyDigest {
		t.Fatalf("new waiver did not change policy: %+v", row)
	}
}

func TestIssueVerifyRuntimeGuidance(t *testing.T) {
	t.Parallel()
	f, _, rows := previewFixture(t, "ntp.servers", timeRepairConfig, timeRepairPolicy)
	good := strings.NewReplacer("198.51.100.10", "198.51.100.12", "198.51.100.11", "198.51.100.13").Replace(timeRepairConfig)
	id, host := rows[0].Finding, f.inv.All()[1]
	set := f.importConfig(t, host, good)
	rec := verifyReceipt(t, f, id, ExitOK, "config_resolved", "--from", "shift", "--snapshot", set.ID)
	if rec.Review == nil || rec.Review.Status != "needs_evidence" || rec.Review.Operation != "netops.clock.check" || len(rec.Review.Inputs) != 2 {
		t.Fatalf("snapshot used as runtime pin: %+v", rec)
	}
	if code, _ := f.command(t, "issues", "recheck", id, "--from", "shift", "--snapshot", set.ID, "--runtime-id", "runtime"); code != ExitUsage {
		t.Fatalf("runtime check accepted a snapshot: %d", code)
	}
	batch := originalCollection(t, f, host, good, time.Now().UTC())
	rec = verifyReceipt(t, f, id, ExitOK, "config_resolved", "--from", "shift", "--collection-id", batch)
	if rec.Review == nil || rec.Review.Status != "needs_evidence" || !slices.Equal(rec.Review.Inputs, []string{"runtime_id"}) {
		t.Fatalf("missing runtime guidance: %+v", rec)
	}
	rec = verifyReceipt(t, f, id, ExitOK, "config_resolved", "--from", "shift", "--collection-id", batch, "--runtime-id", "missing")
	if rec.Review == nil || rec.Review.Status != "blocked" || rec.Review.Window == nil || rec.Review.Window.Reason == "" || rec.Service != "not_verified" {
		t.Fatalf("missing runtime sample accepted: %+v", rec)
	}
}
