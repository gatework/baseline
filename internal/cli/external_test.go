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

func TestExternalAcceptance(t *testing.T) {
	t.Parallel()
	f, old, id := newIssueVerification(t)
	track := []string{"issues", "track", id[:12], "--from", "shift", "--ticket", "CHG-123"}
	for _, entry := range []string{"track", "accept"} {
		remote := f
		remote.OperatorEnvironment = "lab"
		if code, _ := remote.command(t, "issues", entry, id, "--ticket", "CHG-123"); code == 0 {
			t.Fatal("remote accepted", entry)
		}
	}
	register := func() string {
		t.Helper()
		code, raw := f.command(t, track...)
		var doc struct {
			Result struct {
				ID string `json:"registration_id"`
			}
		}
		if code != 0 || json.Unmarshal(raw, &doc) != nil || len(doc.Result.ID) != 32 {
			t.Fatalf("track: %d %.750s", code, raw)
		}
		return doc.Result.ID
	}
	reg := register()
	if register() != reg {
		t.Fatal("repeat registered twice")
	}
	check := func(want string) {
		t.Helper()
		code, raw := f.command(t, "change", "--show", reg)
		if code != 0 || !bytes.Contains(raw, []byte(want)) {
			t.Fatalf("show: %d %.1000s", code, raw)
		}
		remote := f
		remote.OperatorEnvironment = "lab"
		_, raw = remote.command(t, "status", "--snapshot", old)
		if !bytes.Contains(raw, []byte(want)) {
			t.Fatalf("missing progress: %.1400s", raw)
		}
		for _, v := range []string{reg, "CHG-123", "SVC-78"} {
			if bytes.Contains(raw, []byte(v)) {
				t.Fatal("private value escaped", v)
			}
		}
	}
	check("manual_pending")
	good := f.importConfig(t, f.inv.All()[1], verifyGood)
	bad := f.importConfig(t, f.inv.All()[1], verifyBad)
	accept := []string{"issues", "accept", reg, "--ticket", "CHG-123", "--evidence", "SVC-78", "--snapshot", good.ID}
	for i, value := range map[int]string{4: "OTHER", 6: "", 8: bad.ID} {
		args := slices.Clone(accept)
		args[i] = value
		if code, _ := f.command(t, args...); code == 0 {
			t.Fatal("accepted invalid evidence", i)
		}
	}
	check("manual_pending")
	proof := verifyReceipt(t, f, id, ExitOK, "config_resolved", "--from", "shift", "--snapshot", good.ID)
	for _, ref := range []string{proof.NewRef, reg, id, good.ID, "CHG-123"} {
		args := slices.Clone(accept)
		args[6] = ref
		if code, _ := f.command(t, args...); code == 0 {
			t.Fatal("configuration used as on-site acceptance")
		}
	}
	for range 2 {
		code, body := f.command(t, accept...)
		if code != 0 || !bytes.Contains(body, []byte("manual_accepted")) {
			t.Fatalf("accept: %d %.1100s", code, body)
		}
	}
	if code, _ := f.command(t, append(accept[:6:6], "NEW", "--snapshot", good.ID)...); code == 0 {
		t.Fatal("overwrote acceptance")
	}
	check("manual_accepted")
	receipt := verifyReceipt(t, f, id, ExitOK, "config_resolved", "--from", "shift", "--snapshot", good.ID)
	if receipt.Service != "not_verified" || len(receipt.Registrations) != 1 || receipt.Registrations[0].Reason != "manual_accepted" {
		t.Fatal("manual outcome not independent", receipt)
	}
	checkDamagedField(t, f, reg, old, accept, track)
}

func checkDamagedField(t *testing.T, f boundFixture, reg, old string, accept, track []string) {
	t.Helper()
	// Only one member of the two-device inventory has a configuration.
	code, raw := f.command(t, "status", "--pending", "--snapshot", old)
	var summary struct {
		Result struct {
			Tracking changeTracking `json:"tracking"`
			Pending  pendingPage    `json:"pending_changes"`
		}
	}
	if code != ExitIncomplete || json.Unmarshal(raw, &summary) != nil || summary.Result.Tracking.Partial || summary.Result.Tracking.ManualAccepted != 1 || summary.Result.Tracking.Complete != 0 || summary.Result.Pending.Total != 0 {
		t.Fatalf("accepted row still pending or counted as automatic: %d %.950s", code, raw)
	}
	// A damaged acceptance cannot silently disappear from the pending queue.
	var registration string
	if err := filepath.WalkDir(f.Home, func(path string, d os.DirEntry, err error) error {
		if err == nil && d.Name() == reg+".json" && filepath.Base(filepath.Dir(path)) == "registrations" {
			registration = path
		}
		if err == nil && d.Name() == reg+".json" && filepath.Base(filepath.Dir(path)) == "acceptances" {
			return os.WriteFile(path, []byte("{"), 0600)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, raw = f.command(t, "status", "--pending", "--snapshot", old)
	if json.Unmarshal(raw, &summary) != nil || !summary.Result.Tracking.Partial || summary.Result.Pending.Total != 1 || !bytes.Contains(raw, []byte("receipt_unverified")) {
		t.Fatalf("lost damaged receipt: %.950s", raw)
	}
	if c, body := f.command(t, "change", "--show", reg); c != ExitIncomplete || !bytes.Contains(body, []byte("CHG-123")) || !bytes.Contains(body, []byte("receipt_unverified")) || bytes.Contains(body, []byte("SVC-78")) {
		t.Fatalf("missing original registration: %d %.400s", c, body)
	}
	if code, _ := f.command(t, accept...); code == 0 {
		t.Fatal("overwrote corrupt acceptance")
	}
	if err := os.Remove(registration); err != nil {
		t.Fatal(err)
	}
	_, raw = f.command(t, "status", "--pending", "--snapshot", old)
	summary.Result.Tracking = changeTracking{}
	if json.Unmarshal(raw, &summary) != nil || !summary.Result.Tracking.Partial || summary.Result.Tracking.Registrations != 0 {
		t.Fatal("missing registration went unnoticed")
	}
	if code, _ := f.command(t, track...); code == 0 {
		t.Fatal("re-created missing registration under orphan acceptance")
	}
}

func TestExternalRequiresManualDesign(t *testing.T) {
	t.Parallel()
	f, _, rows := previewFixture(t, "ntp.servers", timeRepairConfig, timeRepairPolicy)
	for _, v := range []string{"CHG-1", strings.Repeat("x", 140)} {
		if code, _ := f.command(t, "issues", "track", rows[0].Finding, "--from", "shift", "--ticket", v); code == 0 {
			t.Fatal("accepted scripted change")
		}
	}
}
