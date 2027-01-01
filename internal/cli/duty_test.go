package cli

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func dutyStatus(t *testing.T, f boundFixture, args ...string) (managementStatus, int) {
	t.Helper()
	code, raw := f.command(t, args...)
	var reply struct{ Result managementStatus }
	if code == ExitUsage || json.Unmarshal(raw, &reply) != nil || reply.Result.Tracking == nil || reply.Result.Pending == nil {
		t.Fatalf("status: %d %.500s", code, raw)
	}
	return reply.Result, code
}

func TestDutyFindFieldTicket(t *testing.T) {
	t.Parallel()
	f, snap, id := newIssueVerification(t)
	ids := map[string]string{}
	for _, ticket := range []string{"CHG-32", "CHG-321"} {
		code, body := f.command(t, "issues", "track", id, "--from", "shift", "--ticket", ticket)
		var doc struct{ Result fieldRecord }
		if code != ExitOK || json.Unmarshal(body, &doc) != nil || doc.Result.ID == "" {
			t.Fatalf("registration: %d %.450s", code, body)
		}
		ids[ticket] = doc.Result.ID
	}
	q := []string{"status", "--snapshot", snap, "--select", "id=b", "--pending", "--ticket", "CHG-32"}
	first, code := dutyStatus(t, f, q...)
	if first.Tracking.Registrations != 1 || first.Pending.Total != 1 || first.Pending.Rows[0].Registration != ids["CHG-32"] {
		t.Fatal("expected exact ticket match", first.Pending)
	}
	text := f.followText(t, code, q...)
	if strings.Contains(text, ids["CHG-321"]) || strings.Contains(text, "固定巡检") || !strings.Contains(text, showChangeCommand("lab", ids["CHG-32"])) {
		t.Fatal(text)
	}
	list := q[:len(q)-2]
	all, allCode := dutyStatus(t, f, list...)
	plain := f.followText(t, allCode, list...)
	if !strings.Contains(plain, "工单 CHG-32\n") || !strings.Contains(plain, "工单 CHG-321\n") {
		t.Fatal("tickets on the same device indistinguishable", plain)
	}
	if _, machine := f.command(t, list...); bytes.Contains(machine, []byte("CHG-32")) {
		t.Fatal("private ticket leaked into the JSON projection")
	}
	if all.Tracking.Pending != 2 || all.Tracking.PendingDevices != 1 {
		t.Fatal(all.Tracking)
	}
	none := append(slices.Clone(q[:len(q)-1]), "chg-32")
	if status, _ := dutyStatus(t, f, none...); status.Tracking.Registrations != 0 || !strings.Contains(f.followText(t, code, none...), textPendingEmpty) {
		t.Fatal("missing ticket must not look accepted")
	}
	for _, bad := range [][]string{
		{"status", "--snapshot", snap, "--ticket", "CHG-32"},
		append(slices.Clone(q), "--group-ref", all.Pending.Ref),
		append(slices.Clone(q[:len(q)-1]), ""),
		append(slices.Clone(q[:len(q)-1]), "abc\n"),
	} {
		if code, _ := f.command(t, bad...); code != ExitUsage {
			t.Fatalf("accepted invalid filter %v", bad)
		}
	}
	remote := f
	remote.OperatorEnvironment = "lab"
	if code, body := remote.command(t, q...); code != ExitUsage || bytes.Contains(body, []byte(ids["CHG-32"])) {
		t.Fatalf("remote ticket lookup: %d %.240s", code, body)
	}
	good := f.importConfig(t, f.inv.All()[1], verifyGood)
	if code, body := f.command(t, "issues", "accept", ids["CHG-32"], "--ticket", "CHG-32", "--snapshot", good.ID, "--evidence", "CHECK-32"); code != ExitOK {
		t.Fatalf("accept: %d %.280s", code, body)
	}
	accepted, code := dutyStatus(t, f, q...)
	after := f.followText(t, code, q...)
	if accepted.Tracking.Pending != 0 || accepted.Tracking.ManualAccepted != 1 || accepted.Tracking.Complete != 0 || !strings.Contains(after, "人工验收 1 次") || !strings.Contains(after, ids["CHG-32"]) || strings.Contains(after, ids["CHG-321"]) {
		t.Fatal(after)
	}
	if other, _ := dutyStatus(t, f, append(slices.Clone(q), "--reason", "manual_pending")...); other.Tracking.Registrations != 0 {
		t.Fatal("closed registration leaked into a reason filter")
	}
}

func TestDutyFindPlanTicket(t *testing.T) {
	t.Parallel()
	f := newClockFixture(t)
	text := f.followText(t, ExitOK, "change", "--show", f.registration.Run)
	if !strings.Contains(text, "配置 待核实") || strings.Contains(text, "not_verified") || strings.Contains(text, "false") {
		t.Fatal("untranslated change progress", text)
	}
	snap := f.importConfig(t, f.device, timeRepairConfig)
	query := []string{"status", "--pending", "--snapshot", snap.ID, "--ticket", "LAB-42"}
	p, _ := dutyStatus(t, f.boundFixture, query...)
	if p.Pending.Total != 1 || p.Pending.Rows[0].Manual || p.Pending.Rows[0].Registration != f.registration.Run {
		t.Fatal("plan ticket missing", p.Pending)
	}
	query[len(query)-1] = "LAB-4"
	if p, _ := dutyStatus(t, f.boundFixture, query...); p.Tracking.Registrations != 0 {
		t.Fatal("plan ticket prefix matched")
	}
}

func TestDutyPendingKeepsFreeTextPrivate(t *testing.T) {
	t.Parallel()
	for _, local := range []bool{true, false} {
		p := &pendingPage{limit: 2}
		p.add("key", "local-device", "2026-12-02", manualProgress{Registration: "id", ticket: "private note", Reason: "manual_pending"})
		p.finish(local, false)
		if len(p.Rows) != 1 || !local && p.Rows[0].ticket != "" {
			t.Fatal("linked ticket not cleared")
		}
		data, err := json.Marshal(p)
		if err != nil || bytes.Contains(data, []byte("private note")) {
			t.Fatal("serialized free-form ticket")
		}
	}
}

func TestDutyPendingNavigation(t *testing.T) {
	t.Parallel()
	f, snap, id := newIssueVerification(t)
	for _, ticket := range []string{"CHG-71", "CHG-72"} {
		if code, _ := f.command(t, "issues", "track", id, "--from", "shift", "--ticket", ticket); code != ExitOK {
			t.Fatal("register")
		}
	}
	query := []string{"status", "--pending", "--snapshot", snap, "--select", "id=b", "--exclude", "id=a", "--limit", "1", "--since", "2001-01-01", "--until", "2099-01-01", "--reason", "manual_pending"}
	first, code := dutyStatus(t, f, query...)
	text := f.followText(t, code, query...)
	args := followArgs(t, text, "status")
	if !slices.Contains(args, "--group-ref") || !slices.Contains(args, "--offset") || !slices.Contains(args, "--limit") {
		t.Fatal(text)
	}
	f.Environ["GATEWORK_ENVIRONMENT"] = "other"
	next, _ := dutyStatus(t, f, args...)
	if len(next.Pending.Rows) != 1 || next.Pending.Ref != first.Pending.Ref || next.Pending.Rows[0].Registration == first.Pending.Rows[0].Registration {
		t.Fatal(next.Pending)
	}
}

func TestDutyManualBatchToSingle(t *testing.T) {
	t.Parallel()
	f, _, id := newIssueVerification(t)
	f.Environ["GATEWORK_ENVIRONMENT"] = "other"
	text := f.followText(t, ExitIncomplete, "issues", "repair-preview", "--group", "rule=clock.timezone", "--from", "shift", "--environment", "lab")
	single := followArgs(t, text, "issues repair-preview")
	if !slices.Contains(single, id) || strings.Contains(text, "--plan") {
		t.Fatal(text)
	}
	next := f.followText(t, ExitOK, single...)
	if !strings.Contains(next, "issues track "+id) {
		t.Fatal(next)
	}
}

func TestDutySingleToLinkedPlan(t *testing.T) {
	t.Parallel()
	f, _, rows := previewFixture(t, "ntp.servers", timeRepairConfig, timeRepairPolicy)
	preview := f.preview(t, rows[0].Finding)
	f.Environ["GATEWORK_ENVIRONMENT"] = "other"
	review := f.followText(t, ExitOK, "issues", "repair-preview", rows[0].Finding[:12], "--from", "shift", "--environment", "lab")
	args := followArgs(t, review, "change --plan")
	if !slices.Contains(args, preview.ScopeDigest) || !slices.Contains(args, "--offline") || len(preview.Required) != 2 {
		t.Fatal(review)
	}
	for _, id := range preview.Required {
		if !slices.Contains(args, id) {
			t.Fatal("missing linked finding")
		}
	}
	code, raw := f.command(t, args...)
	var doc struct{ Result planSummary }
	if code != ExitOK || json.Unmarshal(raw, &doc) != nil || !doc.Result.Publication.Issued {
		t.Fatalf("plan: %d %.400s", code, raw)
	}
}
