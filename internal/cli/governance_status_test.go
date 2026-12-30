package cli

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestManagementOverviewAndRenewal(t *testing.T) {
	t.Parallel()
	const settings = `policy:
  layers: []
  waivers:
    - {id: W-offline, scope: [site=LAB1], checks: [ntp.servers], reason: private-note, owner: private-owner, expires: 2098-01-09}
    - {id: W-legacy, scope: [site=LAB2], checks: [ntp.servers], reason: old, owner: team, expires: 2020-01-09}
`
	f, snap, _ := managedStandardFixture(t, settings)
	day := time.Now()
	f.Now = func() time.Time { return day }
	code, raw := f.command(t, "waivers", "--state", "expired")
	var list struct{ Result waiverList }
	if err := json.Unmarshal(raw, &list); err != nil || code != 0 || list.Result.Total != 1 || list.Result.Rows[0].ID != "W-legacy" {
		t.Fatalf("expired %v: %.500s", code, raw)
	}
	linked := f
	linked.OperatorEnvironment = "lab"
	code, raw = linked.command(t, "waivers", "--select", "site=LAB1")
	if err := json.Unmarshal(raw, &list); err != nil || code != 0 || list.Result.Total != 1 || bytes.Contains(raw, []byte("private-")) || bytes.Contains(raw, []byte("W-offline")) {
		t.Fatalf("linked projection %v: %.500s", code, raw)
	}
	code, raw = linked.command(t, "status", "--snapshot", snap, "--select", "site=LAB1")
	var overview struct {
		Status string
		Result managementStatus
	}
	if err := json.Unmarshal(raw, &overview); err != nil || code == ExitUsage || overview.Status != overview.Result.ResultStatus() || overview.Result.Snapshot != snap || overview.Result.Selected != 1 || overview.Result.Expired != 0 || !overview.Result.Standard.Valid() || len(overview.Result.Priority) > 5 {
		t.Fatalf("status %v: %.700s", code, raw)
	}
	for _, v := range []string{"leaf1", "192.0.2.", "private-", "W-offline"} {
		if bytes.Contains(raw, []byte(v)) {
			t.Errorf("linked overview discloses %s", v)
		}
	}
	args := []string{"standard", "preview", "--snapshot", snap, "--select", "site=LAB1", "--check", "ntp.servers", "--waiver", "W-offline", "--owner", "ops", "--reason", "onsite work", "--expires", "2098-02-01"}
	code, raw = f.command(t, args...)
	var preview struct{ Result StandardPreview }
	if err := json.Unmarshal(raw, &preview); err != nil || code != 0 || preview.Result.Impact.ExceptionChanges != 1 {
		t.Fatalf("renewal %v: %.650s", code, raw)
	}
	for _, bad := range [][]string{args, {"status", "--live"}, {"waivers", "--live"}, {"waivers", "--days", "-1"}, {"patrol", "--exclude", "site=LAB1"}, {"status", "--policy", "candidate.yml"}} {
		if c, _ := linked.command(t, bad...); c != ExitUsage {
			t.Errorf("accepted %s: %d", bad, c)
		}
	}
}

func TestHumanTrialAndMatrix(t *testing.T) {
	t.Parallel()
	f, snap, dir := managedStandardFixture(t, "{}\n")
	var stdout, stderr bytes.Buffer
	f.Stdout, f.Stderr = &stdout, &stderr
	run := func(args ...string) {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		if code := Run(t.Context(), args, f.Env); code == ExitUsage {
			t.Fatalf("unexpected usage error for %v: %s", args, stderr.String())
		}
	}
	trial := filepath.Join(dir, "ntp.yml")
	run("check", "--snapshot", snap, "--policy", trial, "--format", "matrix", "--check", "ntp.servers")
	rows, err := csv.NewReader(&stdout).ReadAll()
	if err != nil || len(rows) != 2 || len(rows[0]) != 7 || rows[0][0] != "device" || !strings.Contains(stderr.String(), "候选策略试算") {
		t.Fatalf("invalid matrix %v %q %s", err, rows, stderr.String())
	}
	run("explain", "ntp.servers", "--policy", trial)
	if !strings.Contains(stdout.String(), "内置默认值") || !strings.Contains(stdout.String(), "候选策略试算") {
		t.Fatalf("missing trial basis or defaults: %s", stdout.String())
	}
	run("check", "--snapshot", snap, "--check", "ntp.servers", "--detail")
	short := stdout.String()
	run("check", "--snapshot", snap, "--check", "ntp.servers", "--details")
	if short == "" || stdout.String() != short {
		t.Fatalf("detail aliases disagree: %s / %s", short, stdout.String())
	}
}

func TestStatusFollowOriginalGroup(t *testing.T) {
	t.Parallel()
	f, snap, dir := managedStandardFixture(t, "{}\n")
	query := []string{"status", "--snapshot", snap, "--select", "site=LAB1"}
	_, raw := f.command(t, query...)
	var first, follow struct{ Result managementStatus }
	if err := json.Unmarshal(raw, &first); err != nil || len(first.Result.Priority) < 2 || first.Result.Assessment == "" {
		t.Fatalf("missing stable overview: %v %.400s", err, raw)
	}
	item := first.Result.Priority[1]
	args := append(slices.Clone(query), "--group-ref", item.Ref, "--limit", "1")
	_, raw = f.command(t, args...)
	if err := json.Unmarshal(raw, &follow); err != nil || follow.Result.Detail == nil || follow.Result.Detail.Total != item.Objects || len(follow.Result.Detail.Rows) != 1 || follow.Result.Detail.Rows[0].Rule != item.Check {
		t.Fatalf("wrong group: %v %.500s", err, raw)
	}
	if err := os.WriteFile(filepath.Join(dir, "baseline.yml"), []byte("policy: ntp.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.command(t, "status", "--snapshot", snap, "--select", "site=LAB1", "--group-ref", item.Ref); code != ExitUsage {
		t.Fatal("changed standard retained stale group", code)
	}
	for _, name := range []string{"status", "waivers"} {
		if code, _ := f.command(t, name, "--no-settings"); code != ExitUsage {
			t.Fatal("formal action accepted no-settings", name)
		}
	}
}
