package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
)

func runStandardTest[T any](t *testing.T, f boundFixture, args ...string) T {
	t.Helper()
	code, raw := f.command(t, append([]string{"standard"}, args...)...)
	var doc struct{ Result T }
	if err := json.Unmarshal(raw, &doc); err != nil || code != 0 {
		t.Fatalf("standard %v: exit %d, %s, %v", args, code, raw, err)
	}
	return doc.Result
}

func standardTestArgs(snap string) []string {
	return []string{"--snapshot", snap, "--select", "site=LAB1", "--check", "ntp.servers", "--params", `{ "servers": ["192.0.2.80", "192.0.2.81"], "min": 2 }`}
}

func saveStandardTest(t *testing.T, f boundFixture, args []string) StandardPreview {
	t.Helper()
	p := runStandardTest[StandardPreview](t, f, append([]string{"preview"}, args...)...)
	save := slices.Concat([]string{"save"}, args, []string{"--name", "initial", "--confirm", string(p.PreviewDigest)})
	return runStandardTest[StandardPreview](t, f, save...)
}

func TestStandardPreviewSemantics(t *testing.T) {
	t.Parallel()
	f, snap, _ := managedStandardFixture(t, "{}\n")
	args := standardTestArgs(snap)
	first := runStandardTest[StandardPreview](t, f, append([]string{"preview"}, args...)...)
	if first.PlansReviewed || len(first.Impact.Plans) != 0 {
		t.Fatal("unexpected plan review")
	}
	args[len(args)-1] = `{"min":2,"servers":["192.0.2.80","192.0.2.81"]}`
	linked := f
	linked.linked = true
	linked.OperatorEnvironment = "lab"
	second := runStandardTest[StandardPreview](t, linked, append([]string{"preview"}, args...)...)
	if !first.PreviewDigest.Valid() || first.PreviewDigest != second.PreviewDigest || first.CandidateDigest != second.CandidateDigest {
		t.Fatal("equivalent JSON changed preview")
	}
	for _, raw := range []string{`{"min":2,"servers":["192.0.2.81","192.0.2.80"]}`, `{"min":2,"servers":["192.0.2.80","192.0.2.81"],"endpoints":[]}`, `{"min":2,"min":2}`} {
		bad := slices.Clone(args)
		bad[len(bad)-1] = raw
		cmd := slices.Concat([]string{"standard", "save"}, bad, []string{"--name", "wrong", "--confirm", string(first.PreviewDigest)})
		if code, _ := f.command(t, cmd...); code == 0 {
			t.Errorf("accepted different or invalid input %s", raw)
		}
	}
	save := slices.Concat([]string{"save"}, args, []string{"--name", "same", "--confirm", string(first.PreviewDigest)})
	runStandardTest[StandardPreview](t, f, save...)
}

type standardSavedView struct {
	State   string          `json:"state"`
	Preview evidence.Digest `json:"preview_sha256"`
	Change  string          `json:"local_change"`
}

func TestStandardRecalculateAcrossDay(t *testing.T) {
	t.Parallel()
	f, snap, dir := managedStandardFixture(t, "policy: ntp.yml\n")
	now := time.Now().UTC()
	f.Now = func() time.Time { return now }
	p := saveStandardTest(t, f, standardTestArgs(snap))
	original := filepath.Join(filepath.Dir(dir), "data", "changes", "baseline", "standards", "initial.json")
	before, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	now = now.AddDate(0, 0, 1)
	for _, args := range [][]string{
		{"standard", "show", "--name", "initial"},
		{"standard", "publish", "--name", "initial", "--confirm", string(p.CandidateDigest), "--ticket", "CHG-A"},
	} {
		if code, out := f.command(t, args...); code != ExitUsage || !bytes.Contains(out, []byte("evaluation_date_changed")) {
			t.Fatalf("accepted stale draft or unspecified cause %d %s", code, out)
		}
	}
	saved := runStandardTest[standardSavedView](t, f, "show", "--name", "initial", "--saved")
	if saved.State != "draft" || saved.Preview != p.PreviewDigest || saved.Change != p.Change || !strings.Contains(saved.Change, "192.0.2.80") {
		t.Fatal("missing original target")
	}
	replay := runStandardTest[standardRecalculation](t, f, "preview", "--from", "initial")
	if replay.Original == nil || replay.Original.Affected != p.Impact.AffectedDevices || replay.EvaluatedOn == replay.PreviousDate || replay.StandardChanged ||
		replay.PreviewDigest == p.PreviewDigest || replay.Change != p.Change || replay.Scope != p.Scope || replay.Snapshot != p.Snapshot || replay.OriginalName != p.Name {
		t.Fatalf("wrong recalculation %+v", replay)
	}
	for _, flags := range [][]string{{"--select", "site=LAB2"}, {"--snapshot", snap}, {"--check", "logging.hosts"}, {"--params", `{"min":1}`}, {"--min-samples", "1"}, {"--reason", "new"}, {"--exclude", "id=leaf1"}, {"--review-plan", string(p.CandidateDigest)}} {
		if code, _ := f.command(t, append([]string{"standard", "preview", "--from", "initial"}, flags...)...); code == 0 {
			t.Fatalf("accepted override %v", flags)
		}
	}
	for _, args := range [][]string{
		{"standard", "save", "--from", "initial", "--name", "new", "--confirm", string(p.PreviewDigest)},
		{"standard", "save", "--from", "initial", "--name", "initial", "--confirm", string(replay.PreviewDigest)},
		{"standard", "show", "--saved"},
	} {
		if code, _ := f.command(t, args...); code == 0 {
			t.Fatalf("accepted %v", args)
		}
	}
	next := runStandardTest[standardRecalculation](t, f, "save", "--from", "initial", "--name", "new", "--confirm", string(replay.PreviewDigest))
	if next.PreviewDigest != replay.PreviewDigest || next.Name != "new" {
		t.Fatalf("wrong saved draft %+v", next)
	}
	after, err := os.ReadFile(original)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("overwrote original: %v", err)
	}
	if review := runStandardTest[StandardPreview](t, f, "show", "--name", "new"); review.PreviewDigest != next.PreviewDigest {
		t.Fatal("replayed digest changed")
	}
	runStandardTest[StandardPublication](t, f, "publish", "--name", "new", "--confirm", string(next.CandidateDigest), "--ticket", "CHG-B")
	if code, _ := f.command(t, "standard", "preview", "--from", "new"); code == 0 {
		t.Fatal("recalculated a published draft")
	}
}

func TestStandardReplaySuggestionAndFormalChange(t *testing.T) {
	t.Parallel()
	f, snap, dir := managedStandardFixture(t, "policy: ntp.yml\n")
	opts := []string{"--snapshot", snap, "--select", "site=LAB1", "--check", "ntp.servers", "--min-samples", "1"}
	s := runStandardTest[StandardSuggestions](t, f, append([]string{"suggest"}, opts...)...)
	args := slices.Concat(opts, []string{"--recommendation", string(s.Recommendations[0].Reference)})
	original := saveStandardTest(t, f, args)
	standard := filepath.Join(dir, "ntp.yml")
	if err := os.WriteFile(standard, []byte("layers: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.command(t, "standard", "show", "--name", "initial"); code == 0 {
		t.Fatal("changed policy accepted")
	}
	replay := runStandardTest[standardRecalculation](t, f, "preview", "--from", "initial")
	if !replay.StandardChanged || replay.Change != original.Change || replay.PreviewDigest == original.PreviewDigest {
		t.Fatalf("incorrect target %+v", replay)
	}
	runStandardTest[standardRecalculation](t, f, "save", "--from", "initial", "--name", "again", "--confirm", string(replay.PreviewDigest))
	if r := runStandardTest[StandardPreview](t, f, "show", "--name", "again"); r.PreviewDigest != replay.PreviewDigest {
		t.Fatal("recommended replay cannot be reviewed")
	}
	if err := os.WriteFile(standard, []byte("layers: [{name: base, checks: {ntp.servers: {params: {exclusive: true, min: 2, servers: [192.0.2.10, 192.0.2.11]}}}}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.command(t, "standard", "preview", "--from", "again"); code == 0 {
		t.Fatal("did not recheck recommendation eligibility")
	}
}

func TestStandardRecalculateWaiverChecksSubject(t *testing.T) {
	t.Parallel()
	const settings = `policy:
  layers: []
  waivers:
    - {id: W1, scope: [site=LAB1], checks: [ntp.servers], subject: '*old*', owner: lab, reason: pending, expires: 2098-01-01}
`
	f, snap, dir := managedStandardFixture(t, settings)
	args := []string{"--snapshot", snap, "--select", "site=LAB1", "--check", "ntp.servers", "--waiver", "W1", "--owner", "ops", "--reason", "scheduled", "--expires", "2098-02-01"}
	p := saveStandardTest(t, f, args)
	if r := runStandardTest[StandardPreview](t, f, "preview", "--from", "initial"); r.Change != p.Change {
		t.Fatal("lost original waiver subject")
	}
	newSettings := strings.ReplaceAll(settings, "*old*", "*new*")
	if err := os.WriteFile(filepath.Join(dir, "baseline.yml"), []byte(newSettings), 0600); err != nil {
		t.Fatal(err)
	}
	if code, out := f.command(t, "standard", "preview", "--from", "initial"); code != ExitUsage || !bytes.Contains(out, []byte("standard_changed")) {
		t.Fatalf("reused waiver ID after subject change %d %s", code, out)
	}
}

func TestStandardReadSavedWithoutInventoryOrSnapshot(t *testing.T) {
	t.Parallel()
	f, snap, dir := managedStandardFixture(t, "{}\n")
	p := saveStandardTest(t, f, standardTestArgs(snap))
	linked := f
	linked.linked = true
	for _, args := range [][]string{{"standard", "show", "--name", "initial", "--saved"}, {"standard", "preview", "--from", "initial"}, {"standard", "save", "--from", "initial", "--name", "new", "--confirm", string(p.PreviewDigest)}} {
		if code, _ := linked.command(t, args...); code == 0 {
			t.Fatal("linked reader accepted", args)
		}
	}
	root := f.profile.Storage().Snapshots
	if err := os.Rename(root, root+"-held"); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.command(t, "standard", "preview", "--from", "initial"); code == 0 {
		t.Fatal("recalculated without the exact snapshot")
	}
	if err := os.Remove(filepath.Join(dir, "inventory.yml")); err != nil {
		t.Fatal(err)
	}
	if r := runStandardTest[standardSavedView](t, f, "show", "--name", "initial", "--saved"); r.Change != p.Change {
		t.Fatal("lost original")
	}
	if code, _ := f.command(t, "standard", "preview", "--from", "initial"); code == 0 {
		t.Fatal("recalculated without evidence")
	}
}

func TestStandardReviewPlan(t *testing.T) {
	t.Parallel()
	f, snap, _ := managedStandardFixture(t, "policy: ntp.yml\n")
	code, body := f.command(t, "change", "--plan", "--snapshot", snap, "--check", "ntp.servers")
	var receipt struct{ Result planSummary }
	if err := json.Unmarshal(body, &receipt); err != nil || code != 0 || !evidence.Digest(receipt.Result.Digest).Valid() {
		t.Fatalf("issue %d %s %v", code, body, err)
	}
	args := append(standardTestArgs(snap), "--review-plan", receipt.Result.Digest)
	p := saveStandardTest(t, f, args)
	if !p.PlansReviewed || len(p.Impact.Plans) != 1 || p.Impact.Plans[0].Digest != receipt.Result.Digest || p.Impact.Plans[0].Affected != 1 {
		t.Fatalf("missing plan impact %v", p.Impact.Plans)
	}
	if r := runStandardTest[StandardPreview](t, f, "show", "--name", "initial"); !r.PlansReviewed || r.PreviewDigest != p.PreviewDigest {
		t.Fatal("lost plan review")
	}
	if r := runStandardTest[standardSave](t, f, "show", "--name", "initial", "--saved"); !slices.Equal(r.Plans, p.Impact.Plans) {
		t.Fatal("lost saved plan impact")
	}
	if code, _ := f.command(t, append([]string{"standard", "preview"}, append(args, "--review-plan", receipt.Result.Digest)...)...); code == 0 {
		t.Fatal("accepted duplicate plans")
	}
	f.linked = true
	if code, _ := f.command(t, append([]string{"standard", "preview"}, args...)...); code == 0 {
		t.Fatal("linked plan review allowed")
	}
}

// Generate a genuine legacy wire record independently of the new digest and
// record encoders. Bytes, including spacing within params, must survive review.
func TestStandardLegacyRecordReplay(t *testing.T) {
	t.Parallel()
	const settings = "policy: ntp.yml\n"
	f, snap, dir := managedStandardFixture(t, settings)
	now := time.Now()
	f.Now = func() time.Time { return now }
	args := standardTestArgs(snap)
	p := runStandardTest[StandardPreview](t, f, append([]string{"preview"}, args...)...)
	legacyEdit := fmt.Sprintf(`{"environment":"lab","snapshot":%q,"scope":"site=LAB1","check":"ntp.servers","params":%q,"quorum":0.6,"min_samples":3,"exact_endpoints":false}`, snap, args[len(args)-1])
	source := evidence.NewHasher("baseline/standard-source/v1").String("settings", string(evidence.DigestString(settings))).
		String("policy", string(p.StandardDigest)).Bool("inline", false).Sum()
	legacy := evidence.NewHasher("baseline/standard-preview/v1").String("intent", legacyEdit).String("source", string(source)).
		String("impact", string(p.Impact.Revision)).Sum()
	body := fmt.Sprintf(`{"name":"legacy","edit":%s,"formal":%q,"candidate":%q,"preview":%q}`, legacyEdit, p.StandardDigest, p.CandidateDigest, legacy)
	path := filepath.Join(filepath.Dir(dir), "data", "changes", "baseline", "standards", "legacy.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(body)
	old := runStandardTest[StandardPreview](t, f, "show", "--name", "legacy")
	if old.PreviewDigest != legacy || legacy == p.PreviewDigest {
		t.Fatalf("legacy digest changed: %v", old.PreviewDigest)
	}
	for _, version := range []int{2, 99} {
		write(strings.TrimSuffix(body, "}") + fmt.Sprintf(`,"preview_version":%d}`, version))
		if code, _ := f.command(t, "standard", "show", "--name", "legacy"); code == 0 {
			t.Errorf("accepted old digest with version %d", version)
		}
	}
	write(body)
	runStandardTest[StandardPublication](t, f, "publish", "--name", "legacy", "--ticket", "legacy-approved", "--confirm", string(old.CandidateDigest))
	after, err := os.ReadFile(path)
	if err != nil || string(after) != body {
		t.Fatalf("legacy record was rewritten: %v", err)
	}
}
