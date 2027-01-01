package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func standardText(t *testing.T, f boundFixture, args ...string) string {
	t.Helper()
	var out, diag bytes.Buffer
	f.Stdout, f.Stderr = &out, &diag
	if code := Run(t.Context(), append([]string{"standard"}, args...), f.Env); code != 0 {
		t.Fatalf("standard %v: exit %d %s %s", args, code, out.String(), diag.String())
	}
	return out.String()
}

// Test fixtures use single-word arguments and compact JSON without spaces.
// Replay the printed line through the same CLI without invoking a shell.
func nextStandardStep(t *testing.T, output, action string) []string {
	t.Helper()
	for line := range strings.Lines(output) {
		step, ok := strings.CutPrefix(strings.TrimSpace(line), "baseline standard ")
		if !ok || !strings.HasPrefix(step, action+" --environment lab ") {
			continue
		}
		args := strings.Fields(step)
		for i := range args {
			args[i] = strings.Trim(args[i], "'")
		}
		return args
	}
	t.Fatalf("no scoped %s command in %s", action, output)
	return nil
}

func TestStandardTextSuggestionThroughReview(t *testing.T) {
	t.Parallel()
	f, snap, dir := managedStandardFixture(t, "{}\n")
	s := standardText(t, f, "suggest", "--select", "site=LAB1", "--snapshot", snap, "--check", "ntp.servers",
		"--quorum", "0.75", "--min-samples", "1", "--exact-endpoints")
	p := standardText(t, f, nextStandardStep(t, s, "preview")...)
	if !strings.Contains(p, "--recommendation") || strings.Contains(p, "--params") {
		t.Fatalf("suggestion should use its reference %s", p)
	}
	saved := standardText(t, f, nextStandardStep(t, p, "save")...)
	show := nextStandardStep(t, saved, "show")
	repeated := standardText(t, f, nextStandardStep(t, s, "preview")...)
	if !slices.Equal(nextStandardStep(t, repeated, "show"), show) || strings.Contains(repeated, "standard save") {
		t.Fatalf("suggestion should reuse the saved draft %s", repeated)
	}
	review := standardText(t, f, show...)
	if !strings.Contains(review, "--confirm") || !strings.Contains(review, "审批工单") || strings.Contains(review, "standard publish") {
		t.Fatalf("approval handoff %s", review)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "baseline.yml")); err != nil || string(got) != "{}\n" {
		t.Fatalf("formal standard changed %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "inventory.yml")); err != nil {
		t.Fatal(err)
	}
	if h := standardText(t, f, "history"); !strings.Contains(h, show[len(show)-1]) {
		t.Fatalf("missing draft after inventory removed %s", h)
	}
}

func TestStandardTextSaveAndRecalculate(t *testing.T) {
	t.Parallel()
	f, snap, _ := managedStandardFixture(t, "policy: ntp.yml\n")
	code, body := f.command(t, "change", "--plan", "--snapshot", snap, "--check", "ntp.servers")
	var receipt struct{ Result planSummary }
	if err := json.Unmarshal(body, &receipt); err != nil || code != 0 || receipt.Result.Digest == "" {
		t.Fatalf("plan %d %s %v", code, body, err)
	}
	args := append(standardTestArgs(snap), "--review-plan", receipt.Result.Digest, "--limit", "1")
	p := standardText(t, f, append([]string{"preview"}, args...)...)
	save := nextStandardStep(t, p, "save")
	saved := standardText(t, f, save...)
	show := nextStandardStep(t, saved, "show")
	name := show[len(show)-1]
	if !strings.Contains(standardText(t, f, show...), receipt.Result.Digest) {
		t.Fatal("lost reviewed plan")
	}
	recalc := standardText(t, f, "preview", "--from", name)
	again := standardText(t, f, nextStandardStep(t, recalc, "save")...)
	review := nextStandardStep(t, again, "show")
	repeated := standardText(t, f, "preview", "--from", name)
	if !slices.Equal(nextStandardStep(t, repeated, "show"), review) || strings.Contains(repeated, "standard save") {
		t.Fatalf("recalculation should reuse its own saved draft %s", repeated)
	}
	if name == review[len(review)-1] || !strings.Contains(standardText(t, f, review...), receipt.Result.Digest) {
		t.Fatal("expected an independent review with the original plan")
	}
}

func TestStandardTextPrivateRenewal(t *testing.T) {
	t.Parallel()
	const settings = `policy:
  layers: []
  waivers:
    - {id: W1, scope: [site=LAB1], checks: [ntp.servers], owner: original-ops, reason: old-private, expires: 2098-01-01}
`
	f, snap, _ := managedStandardFixture(t, settings)
	args := []string{"--snapshot", snap, "--select", "site=LAB1", "--check", "ntp.servers", "--waiver", "W1",
		"--owner", "named-ops", "--reason", "new-private", "--expires", "2098-02-01"}
	preview := standardText(t, f, append([]string{"preview"}, args...)...)
	saveStandardTest(t, f, args)
	for _, output := range []string{preview, standardText(t, f, "show", "--name", "initial"), standardText(t, f, "show", "--name", "initial", "--saved")} {
		if !strings.Contains(output, "2098-02-01") {
			t.Fatal("missing expiry")
		}
		for _, private := range []string{"original-ops", "old-private", "named-ops", "new-private", "--waiver", "standard save"} {
			if strings.Contains(output, private) {
				t.Fatal("exposed private waiver fields or a save command")
			}
		}
	}
}
