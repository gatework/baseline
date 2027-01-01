package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fieldTicket(t *testing.T, f boundFixture, id, ticket string) fieldRecord {
	t.Helper()
	code, raw := f.command(t, "issues", "track", id[:issuePrefixLen], "--from", "shift", "--ticket", ticket)
	var doc struct{ Result fieldRecord }
	if code != ExitOK || json.Unmarshal(raw, &doc) != nil || doc.Result.ID == "" {
		t.Fatalf("track: %d %.450s", code, raw)
	}
	return doc.Result
}

func TestFieldRejectsReusedReferences(t *testing.T) {
	t.Parallel()
	f, original, id := newIssueVerification(t)
	reg := fieldTicket(t, f, id, "CHG-321")
	good := f.importConfig(t, f.inv.All()[1], verifyGood)
	verified := verifyReceipt(t, f, id, ExitOK, "config_resolved", "--from", "shift", "--snapshot", good.ID)
	accept := func(ref string) int {
		code, _ := f.command(t, "issues", "accept", reg.ID, "--ticket", reg.Ticket, "--snapshot", good.ID, "--evidence", ref)
		return code
	}
	for _, ref := range []string{id[:12], original, strings.ToUpper(original), strings.ToUpper(id[:13]), strings.ToUpper(id), strings.ToUpper(reg.ID), strings.ToUpper(good.ID), strings.ToUpper(verified.NewRef), string(reg.Digest)[:16], strings.ToUpper(string(reg.Standard)), "chg-321", "EVIDENCE_REF", "TICKET_ID"} {
		if code := accept(ref); code != ExitUsage {
			t.Fatalf("reused %q as evidence (exit %d)", ref, code)
		}
	}
	if code := accept("UAT-321"); code != ExitOK {
		t.Fatalf("valid evidence: %d", code)
	}
	// An old, internally consistent receipt may have been recorded with a
	// short finding ID. Keep the registration visible without accepting it.
	writeLegacyFieldReceipt(t, f, reg, strings.ToUpper(id[:16]))
	checkUnverifiedField(t, f, reg, good.ID)
}

// Re-encode only the fields written before the original observation was
// embedded. The old receipt must have a valid checksum and remain immutable.
func writeLegacyFieldReceipt(t *testing.T, f boundFixture, reg fieldRecord, ref string) {
	t.Helper()
	root := (&app{env: f.Env}).remediationStateFor(reg.Environment)
	path := filepath.Join(root, "external", "acceptances", reg.ID+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var old fieldReceipt[fieldAcceptance]
	if err := json.Unmarshal(data, &old); err != nil {
		t.Fatal(err)
	}
	old.Data.Evidence = ref
	old.Sum, err = fieldDigest(old.Data)
	if err != nil {
		t.Fatal(err)
	}
	data, err = json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, data) {
			t.Errorf("legacy receipt changed: %v", err)
		}
	})
}

func checkUnverifiedField(t *testing.T, f boundFixture, reg fieldRecord, snapshot string) {
	t.Helper()
	code, raw := f.command(t, "change", "--show", reg.ID)
	var show struct{ Result fieldRecord }
	if code != ExitIncomplete || json.Unmarshal(raw, &show) != nil || show.Result.ID != reg.ID || show.Result.Acceptance != nil || show.Result.Reason != "receipt_unverified" || bytes.Contains(raw, []byte("evidence_ref")) {
		t.Fatalf("old receipt incorrectly trusted: %d %.600s", code, raw)
	}
	s, code := dutyStatus(t, f, "status", "--snapshot", snapshot, "--pending", "--ticket", reg.Ticket)
	if code != ExitIncomplete || !s.Tracking.Partial || s.Tracking.ManualAccepted != 0 || s.Tracking.Pending != 1 || s.Tracking.Complete != 0 {
		t.Fatalf("invalid receipt lost from queue: %+v", s.Tracking)
	}
	if len(s.Pending.Rows) != 1 || s.Pending.Rows[0].Registration != reg.ID || s.Pending.Rows[0].Reason != "receipt_unverified" {
		t.Fatalf("missing original registration: %+v", s.Pending)
	}
	if code, _ := f.command(t, "issues", "accept", reg.ID, "--ticket", reg.Ticket, "--snapshot", snapshot, "--evidence", "UAT-456"); code == ExitOK {
		t.Fatal("replaced unverified receipt")
	}
}

func TestFieldLegacyAcceptance(t *testing.T) {
	f, before, id := newIssueVerification(t)
	reg := fieldTicket(t, f, id, "CHG-321")
	after := f.importConfig(t, f.inv.All()[1], verifyGood).ID
	const proof = "UAT-321"
	if code, raw := f.command(t, "issues", "accept", reg.ID, "--ticket", reg.Ticket, "--snapshot", after, "--evidence", proof); code != ExitOK {
		t.Fatalf("accept: %d %.450s", code, raw)
	}
	// Each subtest replaces the same synthetic receipt, so run them serially.
	t.Run("independent record", func(t *testing.T) {
		writeLegacyFieldReceipt(t, f, reg, proof)
		code, raw := f.command(t, "change", "--show", reg.ID)
		var show struct{ Result fieldRecord }
		if code != ExitOK || json.Unmarshal(raw, &show) != nil || show.Result.ID != reg.ID || show.Result.Reason != "manual_accepted" || show.Result.Acceptance == nil || show.Result.Acceptance.Evidence != proof {
			t.Fatalf("valid legacy receipt lost: %d %.600s", code, raw)
		}
		s, _ := dutyStatus(t, f, "status", "--snapshot", after, "--pending", "--ticket", reg.Ticket)
		if s.Tracking.Partial || s.Tracking.ManualAccepted != 1 || s.Tracking.Complete != 0 || s.Tracking.Pending != 0 || s.Pending.Total != 0 {
			t.Fatalf("incorrect legacy acceptance count: %+v", s.Tracking)
		}
	})
	for _, tc := range []struct{ name, ref string }{
		{"original snapshot", before},
		{"short original snapshot", strings.ToUpper(before[:issuePrefixLen])},
		{"recheck snapshot", after},
		{"uppercase recheck snapshot", strings.ToUpper(after)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeLegacyFieldReceipt(t, f, reg, tc.ref)
			checkUnverifiedField(t, f, reg, after)
		})
	}
	t.Run("original report unavailable", func(t *testing.T) {
		writeLegacyFieldReceipt(t, f, reg, proof)
		path := filepath.Join(catalogRootForTest(f), reg.Report)
		if err := os.Rename(path, path+".archived"); err != nil {
			t.Fatal(err)
		}
		checkUnverifiedField(t, f, reg, after)
	})
}
