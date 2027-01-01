package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	envindex "github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/internal/repairfile"
	"github.com/gatework/baseline/remediate"
)

func TestPendingTrackingCountsAndRedaction(t *testing.T) {
	t.Parallel()
	day := time.Date(2026, 12, 2, 7, 58, 0, 0, time.FixedZone("local", 8*3600))
	p := &pendingPage{Since: "2026-12-01", Until: "2026-12-01", limit: 10}
	tr := newTracking("lab", false, p)
	a := device.Device{ID: "leaf-a", Name: "private-leaf", Site: "private-site"}
	b := device.Device{ID: "leaf-b", Name: "private-core", Site: "private-site"}
	tr.add(a, manualProgress{RegisteredAt: day, Registration: "private-1", Reason: "business_pending"})
	tr.add(b, manualProgress{RegisteredAt: day, Registration: "private-1", Reason: "configuration_pending"})
	tr.add(a, manualProgress{RegisteredAt: day.Add(time.Minute), Registration: "private-2", Manual: true, Reason: "manual_pending"})
	tr.add(b, manualProgress{RegisteredAt: day, Registration: "private-3", Manual: true, Reason: "manual_accepted"})
	tr.add(b, manualProgress{RegisteredAt: day, Registration: "private-4", Reason: "verified"})
	tr.add(b, manualProgress{RegisteredAt: day.Add(2 * time.Minute), Registration: "private-5", Reason: "policy_changed"})
	result := tr.summary(false)
	if result.Registrations != 4 || result.Complete != 1 || result.ManualAccepted != 1 || result.Pending != 2 || result.PendingRows != 3 || result.PendingDevices != 2 {
		t.Fatalf("tracking: %+v", result)
	}
	if p.Total != 3 || p.DistinctDevices != 2 || p.DistinctRegistrations != 2 || len(p.Rows) != 3 || !p.Rows[0].Manual || p.Rows[1].Manual || p.Rows[0].Date != "2026-12-01" {
		t.Fatalf("pending: %+v", p)
	}
	raw, err := json.Marshal([]any{result, p})
	if err != nil || bytes.Contains(raw, []byte("private-")) {
		t.Fatalf("linked projection: %s %v", raw, err)
	}
}

func TestPendingTrackingStablePages(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "leaf"}
	first := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rows := []manualProgress{
		{RegisteredAt: first, Registration: "old", Reason: "runtime_pending"},
		{RegisteredAt: first.Add(time.Hour), Registration: "b", Reason: "runtime_pending"},
		{RegisteredAt: first.Add(time.Hour), Registration: "a", Reason: "runtime_pending"},
		{RegisteredAt: first.Add(time.Hour), Registration: "manual", Manual: true, Reason: "manual_pending"},
	}
	read := func(offset int, partial bool) *pendingPage {
		p := &pendingPage{Reason: "runtime_pending", Offset: offset, limit: 1}
		tr := newTracking("lab", true, p)
		for _, row := range rows {
			tr.add(d, row)
		}
		tr.summary(partial)
		return p
	}
	p := read(0, false)
	slices.Reverse(rows)
	next := read(1, false)
	if p.Total != 3 || next.Total != 3 || p.Ref == "" || p.Ref != next.Ref || p.Rows[0].Registration != "a" || next.Rows[0].Registration != "b" {
		t.Fatalf("unstable pages: %+v %+v", p, next)
	}
	if p.Ref == read(0, true).Ref {
		t.Fatal("partial history reused previous ref")
	}
	rows[len(rows)-1].Verification = "other"
	if p.Ref == read(0, false).Ref {
		t.Fatal("off-page verification did not change ref")
	}
}

func TestStatusReasonScopeAndPaging(t *testing.T) {
	t.Parallel()
	f, snap, id := newIssueVerification(t)
	for i := range 2 {
		if code, raw := f.command(t, "issues", "track", id, "--from", "shift", "--ticket", fmt.Sprintf("TEST-%d", i)); code != ExitOK {
			t.Fatalf("track: %d %.360s", code, raw)
		}
	}
	query := []string{"status", "--snapshot", snap, "--select", "id=b", "--pending", "--limit", "1"}
	filter := append(slices.Clone(query), "--reason", "manual_pending")
	get := func(args []string) managementStatus {
		t.Helper()
		code, raw := f.command(t, args...)
		var doc struct{ Result managementStatus }
		if code == ExitUsage || json.Unmarshal(raw, &doc) != nil || doc.Result.Tracking == nil || doc.Result.Pending == nil {
			t.Fatalf("read: %d %.510s", code, raw)
		}
		return doc.Result
	}
	d := get(filter)
	first := d.Pending
	if d.Tracking.Pending != 2 || first.DistinctDevices != 1 || first.DistinctRegistrations != 2 || first.Next != 1 || !first.Rows[0].Manual {
		t.Fatalf("manual: %+v %+v", first, d.Tracking)
	}
	next := []string{"--group-ref", first.Ref, "--offset", "1"}
	second := get(append(slices.Clone(filter), next...)).Pending
	if second.Ref != first.Ref || second.Next != 0 || second.Rows[0].Registration == first.Rows[0].Registration {
		t.Fatalf("continuation: %+v", second)
	}
	for _, args := range [][]string{
		append(slices.Clone(query), "--reason", "runtime_pending"),
		append(slices.Clone(query), "--until", "2001-01-01"),
	} {
		doc := get(args)
		if doc.Pending.Total != 0 || doc.Tracking.Pending != 0 || doc.Tracking.PendingDevices != 0 || len(doc.Tracking.Groups) != 0 {
			t.Fatalf("divergent filter: %+v %+v", doc.Pending, doc.Tracking)
		}
	}
	for _, args := range [][]string{
		append(slices.Clone(query), next...),
		append(slices.Clone(query), "--reason", "manual_accepted"),
		append(slices.Clone(query), "--reason", "typo"),
		{"status", "--snapshot", snap, "--reason", "manual_pending"},
	} {
		if code, _ := f.command(t, args...); code != ExitUsage {
			t.Errorf("accepted invalid query: %v", args)
		}
	}
}

func issuedTrackingFixture(t *testing.T) (boundFixture, string, string, remediate.Plan, deploy.ManualSource) {
	t.Helper()
	f, snap, rows := previewFixture(t, "ntp.servers", timeRepairConfig, timeRepairPolicy)
	preview := f.preview(t, rows[0].Finding)
	args := []string{"change", "--plan", "--from", "shift", "--scope-sha256", preview.ScopeDigest}
	for _, id := range preview.Required {
		args = append(args, "--finding-id", id)
	}
	code, raw := f.command(t, args...)
	var resp struct{ Result planSummary }
	if code != ExitOK || json.Unmarshal(raw, &resp) != nil || !resp.Result.Publication.Issued {
		t.Fatalf("plan: %d %.600s", code, raw)
	}
	root := (&app{env: f.Env}).remediationStateFor("lab")
	p, err := repairfile.ByDigest(t.Context(), root, resp.Result.Digest)
	if err != nil {
		t.Fatal(err)
	}
	from, err := repairfile.IssuedOrigin(t.Context(), root, p.Digest, p.Environment)
	if err != nil {
		t.Fatal(err)
	}
	return f, snap, root, p, deploy.ManualSource{Standard: from.Standard, Channel: from.Channel, Issuer: from.Issuer, Request: from.Request}
}

func TestPendingUnindexedRegistration(t *testing.T) {
	t.Parallel()
	f, snap, root, p, from := issuedTrackingFixture(t)
	r, err := deploy.AcceptManual(t.Context(), p, root, "reviewer", "TEST-1", p.Digest, from)
	if err != nil {
		t.Fatal(err)
	}
	code, raw := f.command(t, "status", "--snapshot", snap, "--pending")
	var doc struct{ Result managementStatus }
	if code != ExitIncomplete || json.Unmarshal(raw, &doc) != nil || doc.Result.Tracking == nil || !doc.Result.Tracking.Partial || doc.Result.Pending == nil ||
		doc.Result.Pending.Total != 1 || doc.Result.Pending.Rows[0].Registration != r.Run || doc.Result.Pending.Rows[0].Reason != "receipt_unverified" {
		t.Fatalf("unindexed registration: %d %.1650s", code, raw)
	}
}

func TestPendingHistoryBeyondRecentWindow(t *testing.T) {
	t.Parallel()
	f, snap, root, p, from := issuedTrackingFixture(t)
	ctx := t.Context()
	layout := (&app{env: f.Env}).runtimeEnv()
	path, err := envindex.Path(layout.DatabaseTarget("lab"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	db, err := envindex.OpenWriter(ctx, path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	var first string
	const n = 257
	for i := range n {
		r, err := deploy.AcceptManual(ctx, p, root, "reviewer", fmt.Sprintf("TEST-%03d", i), p.Digest, from)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = r.Run
		}
		ref := envindex.Plan{ID: p.Digest, Module: "baseline", Status: "issued"}
		if err := db.SaveChange(ctx, ref, &envindex.Attempt{ID: r.Run, Status: r.Status, ObservedAt: r.RecordedAt}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	code, raw := f.command(t, "status", "--snapshot", snap, "--pending", "--limit", "1")
	var doc struct{ Result managementStatus }
	if code == ExitUsage || json.Unmarshal(raw, &doc) != nil || doc.Result.Tracking == nil || doc.Result.Tracking.Partial || doc.Result.Pending == nil ||
		doc.Result.Pending.Total != n || doc.Result.Pending.DistinctRegistrations != n || doc.Result.Pending.DistinctDevices != 1 {
		t.Fatalf("history: %d %.1300s", code, raw)
	}
	code, raw = f.command(t, "change", "--show", first)
	var receipt struct{ Result registrationStatus }
	if code != ExitOK || json.Unmarshal(raw, &receipt) != nil || receipt.Result.Partial || len(receipt.Result.Progress) != 1 || receipt.Result.Progress[0].Reason != "awaiting_verification" {
		t.Fatalf("old receipt: %d %.1200s", code, raw)
	}
}

func TestStatusPendingKeepsAssessmentCounts(t *testing.T) {
	t.Parallel()
	f, snap, _ := managedStandardFixture(t, "policy: ntp.yml\n")
	read := func(flags ...string) managementStatus {
		t.Helper()
		args := []string{"status", "--snapshot", snap, "--select", "site=LAB1", "--exclude", "id=leaf2"}
		code, raw := f.command(t, append(args, flags...)...)
		var doc struct{ Result managementStatus }
		if code == ExitUsage || json.Unmarshal(raw, &doc) != nil {
			t.Fatalf("status: %d %.700s", code, raw)
		}
		return doc.Result
	}
	all := read()
	pending := read("--pending", "--reason", "manual_pending", "--limit", "1")
	if all.Selected != 1 || len(all.Priority) == 0 || all.OpenObjects == 0 || pending.OpenObjects != all.OpenObjects ||
		pending.Assessment != all.Assessment || pending.Summary.OpenFindings != all.Summary.OpenFindings {
		t.Fatalf("overview=%d/%d pending=%d/%d", all.Summary.OpenFindings, all.OpenObjects, pending.Summary.OpenFindings, pending.OpenObjects)
	}
	if pending.Pending == nil || pending.Pending.Total != 0 || pending.Detail != nil || len(pending.Priority) != 0 {
		t.Fatal("pending query unexpectedly expanded configuration priorities")
	}
	for _, ref := range []string{all.Priority[0].Ref, pending.Pending.Ref} {
		args := []string{"status", "--snapshot", snap, "--select", "site=LAB1", "--exclude", "id=leaf2", "--group-ref", ref}
		if ref == all.Priority[0].Ref {
			args = append(args, "--pending", "--reason", "manual_pending")
		}
		if code, _ := f.command(t, args...); code != ExitUsage {
			t.Fatal("a configuration priority and a registration page must not share a reference")
		}
	}
}
