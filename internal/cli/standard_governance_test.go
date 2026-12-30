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

	"github.com/gatework/netops/v2/operator"
)

func TestStandardRecommendationRejectsExclusiveFloor(t *testing.T) {
	t.Parallel()
	f, snap, _ := managedStandardFixture(t, "policy: {layers: [{name: base, checks: {ntp.servers: {params: {exclusive: true, servers: [192.0.2.18, 192.0.2.19]}}}}]}\n")
	args := []string{"--snapshot", snap, "--check", "ntp.servers", "--select", "site=LAB1"}
	code, raw := f.command(t, append(append([]string{"standard", "suggest"}, args...), "--min-samples", "1")...)
	var result struct{ Result StandardSuggestions }
	if err := json.Unmarshal(raw, &result); code != 0 || err != nil || len(result.Result.Recommendations) != 1 {
		t.Fatalf("suggest %d %s", code, raw)
	}
	r := result.Result.Recommendations[0]
	if !r.Reached || r.Reason != "exclusive_minimum_conflict" || r.Reference != "" {
		t.Errorf("unusable suggestion %+v", r)
	}
	for _, p := range []string{`{"servers":["192.0.2.18"]}`, `{"min":3}`, `{"endpoints":["192.0.2.18"],"servers":[]}`} {
		if code, _ := f.command(t, append(append([]string{"standard", "preview"}, args...), "--params", p)...); code != ExitUsage {
			t.Errorf("inconsistent combination %s accepted", p)
		}
	}
	if code, raw := f.command(t, append(append([]string{"standard", "preview"}, args...), "--params", `{"min":3,"exclusive":false}`)...); code != 0 {
		t.Errorf("non-exclusive additional hosts %d %s", code, raw)
	}
}

func TestStandardRecommendationSwitchRepresentation(t *testing.T) {
	t.Parallel()
	for _, exact := range []bool{false, true} {
		source := "endpoints"
		replacement := "servers"
		if exact {
			source, replacement = replacement, source
		}
		f, snap, _ := managedStandardFixture(t, "policy: {layers: [{name: base, checks: {ntp.servers: {params: {"+source+": [192.0.2.19]}}}}]}\n")
		args := []string{"--snapshot", snap, "--check", "ntp.servers", "--select", "site=LAB1", "--min-samples", "1"}
		if exact {
			args = append(args, "--exact-endpoints")
		}
		code, raw := f.command(t, append([]string{"standard", "suggest"}, args...)...)
		var result struct{ Result StandardSuggestions }
		if err := json.Unmarshal(raw, &result); code != 0 || err != nil || len(result.Result.Recommendations) != 1 {
			t.Fatalf("suggest %d %s", code, raw)
		}
		ref := result.Result.Recommendations[0].Reference
		if !ref.Valid() {
			t.Fatalf("no reference %s", raw)
		}
		code, raw = f.command(t, append(append([]string{"standard", "preview"}, args...), "--recommendation", string(ref))...)
		var review struct{ Result StandardPreview }
		if err := json.Unmarshal(raw, &review); code != 0 || err != nil || !strings.Contains(review.Result.Change, `"`+source+`":[]`) || !strings.Contains(review.Result.Change, `"`+replacement+`":["`) {
			t.Fatalf("representation conversion %d %s", code, raw)
		}
	}
}

func TestStandardGroupingBeforeMask(t *testing.T) {
	t.Parallel()
	const settings = `policy:
  layers:
    - name: first
      scope: [site=LAB1]
      checks:
        ntp.servers: {params: {servers: [192.0.2.18]}}
    - name: second
      scope: [site=LAB2]
      checks:
        ntp.servers: {params: {servers: [192.0.2.19]}}
`
	f, _, _ := managedStandardFixture(t, settings)
	for _, linked := range []bool{false, true} {
		f.linked = linked
		code, raw := f.command(t, "standard", "show", "--check", "ntp.servers")
		var doc struct{ Result StandardShow }
		if err := json.Unmarshal(raw, &doc); code != 0 || err != nil || doc.Result.Total != 2 || len(doc.Result.Requirements) != 2 || bytes.Contains(raw, []byte("192.0.2.")) == linked {
			t.Fatalf("projection %v %d %s", linked, code, raw)
		}
		for i, row := range doc.Result.Requirements {
			if row.Devices != 1 || row.Group != i+1 {
				t.Errorf("group %+v", row)
			}
		}
	}
}

func TestStandardHistoryAndWaiverObjects(t *testing.T) {
	t.Parallel()
	const settings = `policy:
  layers: []
  waivers:
    - {id: W1, scope: [site=LAB1], checks: [ntp.servers], subject: '*private-subject*', owner: lab, reason: pending, expires: 2098-01-01}
`
	f, snap, dir := managedStandardFixture(t, settings)
	now := time.Now()
	f.Now = func() time.Time { return now }
	code, raw := f.command(t, "waivers")
	if code != 0 || !bytes.Contains(raw, []byte("private-subject")) {
		t.Fatalf("no subject %d %s", code, raw)
	}
	linked := f
	linked.linked = true
	if code, raw := linked.command(t, "waivers"); code != 0 || bytes.Contains(raw, []byte("private-subject")) {
		t.Fatalf("unsafe %d %s", code, raw)
	}
	for _, flag := range [][]string{{"--no-settings"}, {"--settings", filepath.Join(dir, "baseline.yml")}} {
		for _, cmd := range [][]string{{"waivers"}, {"survey", "--snapshot", snap, "--draft", "-"}} {
			if code, _ := f.command(t, append(cmd, flag...)...); code != ExitUsage {
				t.Errorf("accepted %v %v", cmd, flag)
			}
		}
	}
	args := []string{"--snapshot", snap, "--check", "ntp.servers", "--select", "site=LAB1", "--waiver", "W1", "--expires", "2098-02-01", "--owner", "ops", "--reason", "scheduled"}
	code, raw = f.command(t, append([]string{"standard", "preview"}, args...)...)
	var p struct{ Result StandardPreview }
	if err := json.Unmarshal(raw, &p); code != 0 || err != nil || !strings.Contains(p.Result.Change, "private-subject") || !strings.Contains(p.Result.Change, "2098-01-01") {
		t.Fatalf("renewal %d %s", code, raw)
	}
	save := append(append([]string{"standard", "save"}, args...), "--name", "review", "--confirm", string(p.Result.PreviewDigest))
	if code, raw = f.command(t, save...); code != 0 {
		t.Fatalf("save %d %s", code, raw)
	}
	show := []string{"standard", "show", "--name", "review"}
	for _, cmd := range [][]string{show, {"standard", "history"}} {
		if code, _ := linked.command(t, cmd...); code == 0 {
			t.Fatal("history available to linked client")
		}
	}
	pub := []string{"standard", "publish", "--name", "review", "--confirm", string(p.Result.CandidateDigest), "--ticket", "T1"}
	if code, raw = f.command(t, pub...); code != 0 {
		t.Fatalf("publish %d %s", code, raw)
	}
	now = now.Add(24 * time.Hour)
	replay := func(state string, wants ...string) {
		t.Helper()
		for _, cmd := range [][]string{show, {"standard", "history"}} {
			code, raw := f.command(t, cmd...)
			for _, key := range slices.Concat([]string{state, "T1", "saved_by", "saved_at", "actor", "effective_at", "private-subject", "2098-01-01", "2098-02-01", string(p.Result.CandidateDigest)}, wants) {
				if code != 0 || !bytes.Contains(raw, []byte(key)) {
					t.Fatalf("missing %q in %v: %d %s", key, cmd, code, raw)
				}
			}
		}
	}
	replay("published")
	if code, raw = f.command(t, "standard", "publish", "--rollback", "--name", "review", "--confirm", string(p.Result.StandardDigest), "--ticket", "T2"); code != 0 {
		t.Fatalf("rollback %d %s", code, raw)
	}
	replay("rolled_back", "T2")
	if code, _ := f.command(t, pub...); code == 0 {
		t.Error("published twice")
	}
}

func TestStandardActorIdentity(t *testing.T) {
	t.Parallel()
	a := app{env: Env{linked: true}}
	actor, err := a.standardActor(operator.WithManagedActor(t.Context(), "reviewer"))
	if err != nil || actor != "managed:reviewer" {
		t.Fatal(actor, err)
	}
	actor, err = a.standardActor(t.Context())
	if err != nil || actor != "linked:unattributed" {
		t.Fatal(actor, err)
	}
}

func TestStandardIncompletePublication(t *testing.T) {
	t.Parallel()
	a := app{env: Env{Environ: map[string]string{"GATEWORK_HOME": t.TempDir()}}}
	base, err := a.standardPath("lab", "draft")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(base), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+".before.json", []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	v, err := a.standardVersion(t.Context(), base, standardRecord{})
	if err != nil || v.Published != nil || v.State != "publication_unconfirmed" {
		t.Fatal(v, err)
	}
}
