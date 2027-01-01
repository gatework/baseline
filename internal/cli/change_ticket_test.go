package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func ticketLookup(t *testing.T, f boundFixture, ticket string, want int) ticketHistory {
	t.Helper()
	code, raw := f.command(t, "change", "--show-ticket", ticket, "--environment", "lab")
	var reply struct {
		Status string
		Result ticketHistory
	}
	if code != want || json.Unmarshal(raw, &reply) != nil || reply.Result.Environment != "lab" || reply.Status != reply.Result.ResultStatus() || bytes.Contains(raw, []byte(ticket)) {
		t.Fatalf("ticket lookup: %d %.650s", code, raw)
	}
	return reply.Result
}

func TestTicketHistoryAcrossInventoryChanges(t *testing.T) {
	t.Parallel()
	f, _, id := newIssueVerification(t)
	reg := fieldTicket(t, f, id, "CHG-321")
	other := fieldTicket(t, f, id, "CHG-3210")
	body, err := os.ReadFile(f.profile.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.profile.Inventory, bytes.ReplaceAll(body, []byte("id: b,"), []byte("id: new-b,")), 0600); err != nil {
		t.Fatal(err)
	}
	f.Environ["GATEWORK_ENVIRONMENT"] = "other"
	out := ticketLookup(t, f, reg.Ticket, ExitOK)
	if len(out.Rows) != 1 || out.Rows[0].Registration != reg.ID || out.Rows[0].Reason != "inventory_changed" || out.Rows[0].Pending != 1 {
		t.Fatal(out)
	}
	if out := ticketLookup(t, f, "chg-321", ExitOK); len(out.Rows) != 0 {
		t.Fatal("case mismatch", out)
	}
	args := []string{"change", "--show-ticket", reg.Ticket, "--environment", "lab"}
	text := f.followText(t, ExitOK, args...)
	if strings.Contains(text, other.ID) || !strings.Contains(text, progressLabels["inventory_changed"]) {
		t.Fatal(text)
	}
	show := followArgs(t, text, "change --show")
	if text := f.followText(t, ExitOK, show...); strings.Contains(text, "issues accept") {
		t.Fatal(text)
	}
	if err := os.Remove(f.profile.Inventory); err != nil {
		t.Fatal(err)
	}
	out = ticketLookup(t, f, reg.Ticket, ExitIncomplete)
	if !out.Partial || len(out.Rows) != 1 || out.Rows[0].Reason != "scope_unverified" {
		t.Fatal(out)
	}
	if text := f.followText(t, ExitIncomplete, show...); strings.Contains(text, "issues accept") || !strings.Contains(text, reg.ID) {
		t.Fatal(text)
	}
}

func TestTicketHistoryMultipleReceipts(t *testing.T) {
	t.Parallel()
	f, snap, id := newIssueVerification(t)
	reg := fieldTicket(t, f, id, "CHG-888")
	later := f.importConfig(t, f.inv.All()[1], verifyBad+"\n")
	if code, body := f.command(t, "check", "--offline", "--snapshot", later.ID, "--check", "clock.timezone", "--save", "evening"); code != ExitOK {
		t.Fatalf("save: %d %.400s", code, body)
	}
	code, body := f.command(t, "issues", "track", id, "--from", "evening", "--ticket", reg.Ticket)
	var doc struct{ Result fieldRecord }
	if code != ExitOK || json.Unmarshal(body, &doc) != nil || doc.Result.ID == reg.ID || doc.Result.ID == "" {
		t.Fatalf("second: %d %.550s", code, body)
	}
	good := f.importConfig(t, f.inv.All()[1], verifyGood)
	for _, record := range []fieldRecord{reg, doc.Result} {
		if code, body := f.command(t, "issues", "accept", record.ID, "--ticket", record.Ticket, "--snapshot", good.ID, "--evidence", "UAT-"+record.Report); code != ExitOK {
			t.Fatalf("accept: %d %.440s", code, body)
		}
		h := ticketLookup(t, f, reg.Ticket, ExitOK)
		if len(h.Rows) != 2 || h.Rows[0].Registration != doc.Result.ID || h.Rows[1].Registration != reg.ID || h.Rows[1].Pending != 0 ||
			(h.Rows[0].Pending != 0) != (record.ID == reg.ID) {
			t.Fatal(h)
		}
	}
	args := []string{"status", "--pending", "--ticket", reg.Ticket, "--snapshot", snap}
	s, status := dutyStatus(t, f, args...)
	if s.Pending.Total != 0 || s.Tracking.ManualAccepted != 2 {
		t.Fatal(s.Tracking)
	}
	history := followArgs(t, f.followText(t, status, args...), "change --show-ticket")
	text := f.followText(t, ExitOK, history...)
	if strings.Count(text, "change --show ") != 2 || !strings.Contains(text, reg.ID) || !strings.Contains(text, doc.Result.ID) {
		t.Fatal(text)
	}
}

func TestTicketHistoryScope(t *testing.T) {
	t.Parallel()
	f := newClockFixture(t)
	ticket := f.registration.Ticket
	h := ticketLookup(t, f.boundFixture, ticket, ExitOK)
	if len(h.Rows) != 1 || h.Rows[0].Manual || h.Rows[0].Registration != f.registration.Run || h.Rows[0].Pending != 1 {
		t.Fatal(h)
	}
	for _, args := range [][]string{
		{"--show-ticket", ""}, {"--show-ticket", " X"}, {"--show-ticket", "X\n"}, {"--show-ticket", "TICKET_ID"},
		{"--show-ticket", ticket, "--apply", f.registration.Plan}, {"--show-ticket", ticket, "--select", "id=b"},
		{"--show-ticket", ticket, "--live"}, {"--show-ticket", ticket, "--ticket", ticket}, {"--show-ticket", ticket, "--snapshot", "other"},
	} {
		if code, raw := f.command(t, append([]string{"change"}, args...)...); code != ExitUsage {
			t.Fatalf("%v: %d %.200s", args, code, raw)
		}
	}
	f.OperatorEnvironment = "lab"
	if code, raw := f.command(t, "change", "--show-ticket", ticket); code != ExitUsage || bytes.Contains(raw, []byte(f.registration.Run)) {
		t.Fatalf("remote: %d %.200s", code, raw)
	}
}

func TestTicketNextStepPinsRecheckedSnapshot(t *testing.T) {
	t.Parallel()
	f, _, id := newIssueVerification(t)
	reg := fieldTicket(t, f, id, "CHG-355")
	newer := f.importConfig(t, f.inv.All()[1], verifyGood)
	q := []string{"issues", "recheck", id, "--from", "shift", "--snapshot", newer.ID}
	text := f.followText(t, ExitOK, q...)
	args := followArgs(t, text, "issues accept")
	if !strings.Contains(text, reg.Ticket) || !strings.Contains(strings.Join(args, " "), "--snapshot "+newer.ID) {
		t.Fatalf("missing original source: %s", text)
	}
	if code, _ := f.command(t, args...); code != ExitUsage {
		t.Fatalf("placeholder must not attest: %d", code)
	}
	fieldTicket(t, f, id, "CHG-356")
	text = f.followText(t, ExitOK, q...)
	if strings.Contains(text, "issues accept") || !strings.Contains(text, reg.Ticket) || !strings.Contains(text, "CHG-356") {
		t.Fatalf("ambiguous ticket: %s", text)
	}
	f.Environ["GATEWORK_ENVIRONMENT"] = "other"
	for i, arg := range args {
		if arg == "EVIDENCE_REF" {
			args[i] = "UAT-355"
		}
	}
	f.followText(t, ExitOK, args...)
	h := ticketLookup(t, f, "CHG-355", ExitOK)
	if len(h.Rows) != 1 || h.Rows[0].Reason != "manual_accepted" {
		t.Fatal(h)
	}
}
