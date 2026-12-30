package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/remediate"
)

func TestManualHandoffFromOperator(t *testing.T) {
	t.Parallel()
	f, snap, rows := previewFixture(t, "ntp.servers", timeRepairConfig, timeRepairPolicy)
	preview := f.preview(t, rows[0].Finding)
	remote := f
	remote.OperatorEnvironment = "lab"
	args := []string{"change", "--plan", "--from", "shift", "--scope-sha256", preview.ScopeDigest}
	for _, fid := range preview.Required {
		args = append(args, "--finding-id", fid)
	}
	code, body := remote.command(t, args...)
	var doc struct{ Result planSummary }
	if code != 0 || json.Unmarshal(body, &doc) != nil || !doc.Result.Publication.Issued || doc.Result.Publication.Resumable || doc.Result.Waves != 0 {
		t.Fatalf("remote plan missing: %d %.600s", code, body)
	}
	id := doc.Result.Digest
	if c, _ := f.command(t, "change", "--plan", "--resume", id); c == 0 {
		t.Fatal("remote publication resumed by local reviewer")
	}
	reg := []string{"change", "--register-manual", id, "--confirm", id, "--ticket", "LAB-42", "--offline"}
	if c, _ := remote.command(t, reg...); c == 0 {
		t.Fatal("remote registration")
	}
	var registration struct{ Result deploy.Report }
	register := func() string {
		t.Helper()
		code, body := f.command(t, reg...)
		if code != 0 || json.Unmarshal(body, &registration) != nil || registration.Result.Status != deploy.Registered || registration.Result.Source == nil || registration.Result.Source.Channel != "operator" || registration.Result.Actor == "" {
			t.Fatalf("manual registration: %d %.900s", code, body)
		}
		return registration.Result.Run
	}
	first := register()
	if first == "" || first != register() {
		t.Fatal("duplicate registration changed attempt ID")
	}
	if c, _ := f.command(t, "change", "--plan", "--resume", id); c == 0 {
		t.Fatal("accepted plan became resumable")
	}
	code, body = f.command(t, "change", "--show", first)
	var follow struct{ Result registrationStatus }
	if code != 0 || json.Unmarshal(body, &follow) != nil || follow.Result.Partial || len(follow.Result.Progress) != 1 || follow.Result.Progress[0].Reason != "awaiting_verification" {
		t.Fatalf("registration follow-up: %d %.1500s", code, body)
	}
	overview := func(view boundFixture, want string) {
		t.Helper()
		code, body := view.command(t, "status", "--snapshot", snap)
		var doc struct{ Result managementStatus }
		if code == ExitUsage || json.Unmarshal(body, &doc) != nil || doc.Result.Tracking == nil {
			t.Fatalf("missing overview: %d %.1200s", code, body)
		}
		v := doc.Result.Tracking
		if v.Partial || v.Registrations != 1 || v.Pending != 1 || v.Complete != 0 || len(v.Groups) != 1 || v.Groups[0].Reason != want {
			t.Fatalf("unexpected overview: %+v", v)
		}
		if view.OperatorEnvironment != "" {
			for _, marker := range []string{"LAB-42", first, id, "192.0.2.", "198.51.100."} {
				if bytes.Contains(body, []byte(marker)) {
					t.Errorf("exposed %s", marker)
				}
			}
		}
	}
	overview(f, "awaiting_verification")
	overview(remote, "awaiting_verification")
	good := strings.NewReplacer("198.51.100.10", "198.51.100.12", "198.51.100.11", "198.51.100.13").Replace(timeRepairConfig)
	set := f.importConfig(t, f.inv.All()[1], good)
	rec := verifyReceipt(t, f, rows[0].Finding, ExitOK, "config_resolved", "--from", "shift", "--snapshot", set.ID)
	if rec.TrackingPartial || len(rec.Registrations) != 1 || rec.Registrations[0].Registration != first ||
		rec.Registrations[0].Reason != "awaiting_verification" || rec.Service != "not_verified" || rec.Review == nil || rec.Review.Status != "needs_evidence" {
		t.Fatalf("offline recheck incorrectly linked: %+v", rec)
	}
	policy := filepath.Join(f.Environ["GATEWORK_CONFIG_HOME"], "baseline.yml")
	if err := os.WriteFile(policy, []byte(strings.ReplaceAll(timeRepairPolicy, "198.51.100.13", "198.51.100.50")), 0600); err != nil {
		t.Fatal(err)
	}
	code, body = f.command(t, reg...)
	if code == 0 || !bytes.Contains(body, []byte("report_policy_mismatch")) {
		t.Fatalf("stale registration: %d %s", code, body)
	}
	overview(f, "policy_changed")
}

func TestRegistrationProgressRequiresIndependentEvidence(t *testing.T) {
	t.Parallel()
	now := time.Now()
	standard := evidence.DigestString("standard")
	p := remediate.Plan{Digest: "plan", StandardDigest: standard}
	d := remediate.DevicePlan{Actions: []remediate.Action{{Stages: []remediate.Stage{{Verify: "ntp_sync"}}}}}
	d.Device.ID = "leaf"
	r := deploy.Report{Run: "registered", RecordedAt: now, Source: &deploy.ManualSource{Standard: standard}}
	v := deploy.Report{Run: "verify", Operation: "verify", Origin: r.Run, RecordedAt: now.Add(time.Minute), Plan: p.Digest, Status: "complete"}
	receipt := &deploy.DeviceReceipt{BusinessRequired: true}
	v.Devices = map[string]*deploy.DeviceReceipt{"leaf": receipt}
	expect := func(reason string) {
		t.Helper()
		if state := registrationProgress(p, r, v, d, standard, true); state.Reason != reason {
			t.Fatalf("expected %s, got %+v", reason, state)
		}
	}
	expect("configuration_pending")
	receipt.ConfigVerified = true
	expect("business_pending")
	receipt.BusinessVerified = true
	expect("persistence_pending")
	receipt.Persisted = true
	expect("runtime_pending")
	if state := registrationProgress(p, r, v, d, standard, true); state.RuntimeOperation != "netops.clock.check" || state.Runtime != "not_verified" || state.Business != "verified" {
		t.Fatal("business probe incorrectly established runtime verification", state)
	}
	d.Actions[0].Stages[0].Verify = "snmp_poll"
	expect("verified")
	v.Status = "incomplete"
	expect("verification_incomplete")
	v.Status = "complete"
	v.Origin = "other"
	expect("receipt_unverified")
	v.Origin = r.Run
	v.RecordedAt = now
	expect("receipt_unverified")
	v.RecordedAt = now.Add(time.Minute)
	standard = evidence.DigestString("different")
	expect("policy_changed")
}

func TestPendingRegistrationScope(t *testing.T) {
	t.Parallel()
	f, snap, rows := previewFixture(t, "ntp.servers", timeRepairConfig, timeRepairPolicy)
	p := f.preview(t, rows[0].Finding)
	args := []string{"change", "--plan", "--from", "shift", "--scope-sha256", p.ScopeDigest}
	for _, fid := range p.Required {
		args = append(args, "--finding-id", fid)
	}
	code, raw := f.command(t, args...)
	var d struct{ Result planSummary }
	if code != ExitOK || json.Unmarshal(raw, &d) != nil || !d.Result.Publication.Issued {
		t.Fatalf("plan: %d %.350s", code, raw)
	}
	digest := d.Result.Digest
	reg := []string{"change", "--register-manual", digest, "--confirm", digest, "--offline", "--ticket"}
	if code, raw = f.command(t, append(reg, "LAB-44")...); code != ExitOK {
		t.Fatalf("register: %d %.350s", code, raw)
	}
	read := func(view boundFixture, extra ...string) *pendingPage {
		t.Helper()
		code, raw := view.command(t, append([]string{"status", "--snapshot", snap, "--pending", "--limit", "1"}, extra...)...)
		var doc struct{ Result managementStatus }
		if code == ExitUsage || json.Unmarshal(raw, &doc) != nil || doc.Result.Pending == nil {
			t.Fatalf("pending: %d %.520s", code, raw)
		}
		return doc.Result.Pending
	}
	first := read(f)
	if first.Total != 1 || first.Rows[0].Registration == "" {
		t.Fatal(first)
	}
	remote := f
	remote.OperatorEnvironment = "lab"
	day := first.Rows[0].Date
	row := read(remote, "--since", day, "--until", day)
	if row.Total != 1 || row.Rows[0].Registration != "" || row.Rows[0].Name != "" || row.Rows[0].Device == "" {
		t.Fatal(row)
	}
	if got := read(f, "--until", "2001-01-01"); got.Total != 0 {
		t.Fatal(got)
	}
	if code, raw = f.command(t, append(reg, "LAB-45")...); code != ExitOK {
		t.Fatalf("register: %d %.350s", code, raw)
	}
	all := read(f)
	if all.Total != 2 || all.Next != 1 || all.Ref == first.Ref {
		t.Fatal(all)
	}
	if second := read(f, "--group-ref", all.Ref, "--offset", "1"); second.Rows[0].Registration == all.Rows[0].Registration || second.Next != 0 {
		t.Fatal(second)
	}
	if code, _ := f.command(t, "status", "--snapshot", snap, "--pending", "--group-ref", first.Ref, "--offset", "1"); code != ExitUsage {
		t.Fatalf("accepted stale receipt page: %d", code)
	}
}
