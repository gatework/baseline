package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gatework/baseline/internal/deploy"
)

func (f boundFixture) followText(t *testing.T, want int, args ...string) string {
	t.Helper()
	var out, diag bytes.Buffer
	f.Stdout, f.Stderr = &out, &diag
	if code := Run(t.Context(), args, f.Env); code != want {
		t.Fatalf("%v returned %d, want %d: %.500s %.300s", args, code, want, out.String(), diag.String())
	}
	return out.String()
}

// The fixture uses only shell-safe ASCII arguments. Replay the printed
// command as CLI arguments without invoking a shell or opening a session.
func followArgs(t *testing.T, text, action string) []string {
	t.Helper()
	for line := range strings.SplitSeq(text, "\n") {
		if _, rest, ok := strings.Cut(line, cliPrefix()+" "+action+" "); ok {
			if !strings.Contains(rest, "--environment lab") {
				t.Fatalf("handoff did not pin lab: %q", line)
			}
			return strings.Fields(action + " " + rest)
		}
	}
	t.Fatalf("missing %s handoff in %.1200s", action, text)
	return nil
}

func TestExternalCommandHandoffKeepsEnvironment(t *testing.T) {
	t.Parallel()
	f, _, id := newIssueVerification(t)
	f.Environ["GATEWORK_ENVIRONMENT"] = "other"
	preview := f.followText(t, ExitOK, "issues", "repair-preview", id[:12], "--from", "shift", "--environment", "lab")
	track := followArgs(t, strings.ReplaceAll(preview, "TICKET_ID", "CHG-321"), "issues track")
	pending := f.followText(t, ExitOK, track...)
	good := f.importConfig(t, f.inv.All()[1], verifyGood)
	recheck := followArgs(t, strings.ReplaceAll(pending, "NEW", good.ID), "issues recheck")
	verified := f.followText(t, ExitOK, recheck...)
	show := followArgs(t, verified, "change --show")
	shown := f.followText(t, ExitOK, show...)
	if !strings.Contains(shown, "CHG-321") || !strings.Contains(shown, textFieldPending) {
		t.Fatalf("lost original ticket: %s", shown)
	}
	accept := followArgs(t, strings.NewReplacer("NEW", good.ID, "EVIDENCE_REF", "UAT-321").Replace(shown), "issues accept")
	f.followText(t, ExitOK, accept...)
	closed := f.followText(t, ExitOK, show...)
	if !strings.Contains(closed, textFieldAccepted) || !strings.Contains(closed, "UAT-321") || strings.Contains(closed, "issues accept") {
		t.Fatalf("wrong follow-up after acceptance: %s", closed)
	}
}

func TestRegistrationShowsVerificationInOriginalEnvironment(t *testing.T) {
	t.Parallel()
	f := newClockFixture(t)
	v := f.verify(t)
	f.Environ["GATEWORK_ENVIRONMENT"] = "other"
	shown := f.followText(t, ExitOK, "change", "--show", f.registration.Run, "--environment", "lab")
	args := followArgs(t, shown, "change --show")
	if len(args) < 3 || args[2] != v.Run {
		t.Fatalf("wrong verification: %v", args)
	}
	f.followText(t, ExitOK, args...)
}

func TestRegistrationMissingIndexIsPartial(t *testing.T) {
	t.Parallel()
	f, _, root, p, from := issuedTrackingFixture(t)
	r, err := deploy.AcceptManual(t.Context(), p, root, "reviewer", "CHG-33", p.Digest, from)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"change", "--show", r.Run}
	code, raw := f.command(t, args...)
	var doc struct {
		Status string
		Result registrationStatus
	}
	if code != ExitIncomplete || json.Unmarshal(raw, &doc) != nil || doc.Status != "partial" || !doc.Result.Partial ||
		doc.Result.Status != deploy.Registered || doc.Result.Run != r.Run || doc.Result.Ticket != r.Ticket {
		t.Fatalf("unindexed registration: %d %.1300s", code, raw)
	}
	text := f.followText(t, ExitIncomplete, args...)
	if !strings.Contains(text, r.Ticket) || !strings.Contains(text, "验收历史不完整") || strings.Contains(text, "--verify") {
		t.Fatalf("unsafe follow-up for incomplete history: %.1000s", text)
	}
}
