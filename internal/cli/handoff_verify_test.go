package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/baseline/report"
)

func handoffOriginal(t *testing.T, f boundFixture, snapshot string) report.Report {
	t.Helper()
	code, raw := f.command(t, "report", "--offline", "--snapshot", snapshot, "--check", "clock.timezone")
	var doc struct{ Result report.Report }
	if json.Unmarshal(raw, &doc) != nil || len(doc.Result.Devices) != 1 || len(doc.Result.Devices[0].Results) != 1 {
		t.Fatalf("expected a single configuration issue: %d %.500s", code, raw)
	}
	return doc.Result
}

func handoffApp(f boundFixture, snapshot string) *app {
	a := &app{env: f.Env, snapshotID: snapshot}
	a.read.Environment = "lab"
	a.read.Offline = true
	return a
}

func TestVerifyHandoffTimeBoundary(t *testing.T) {
	t.Parallel()
	f, before, id := newIssueVerification(t)
	host := f.inv.All()[1]
	key := cache.DeviceKey(host, host.Labels["view"])
	old := handoffOriginal(t, f, before)
	newSet := f.importConfig(t, host, verifyGood)
	observed := newSet.Manifest.Members[0].ObservedAt
	batch := originalCollection(t, f, host, verifyGood, observed)
	for _, tc := range []struct {
		name, snapshot, batch string
		minTime               time.Time
		basis                 report.TimeBasis
		state, reason         string
	}{
		{"equal_after", newSet.ID, "", observed, "", "config_resolved", ""},
		{"batch", "", batch, observed, "", "config_resolved", ""},
		{"older_snapshot", newSet.ID, "", observed.Add(time.Nanosecond), "", "insufficient_evidence", "before_after_report"},
		{"older_batch", "", batch, observed.Add(time.Nanosecond), "", "insufficient_evidence", "before_after_report"},
		{"original_reused", before, "", time.Time{}, "", "still_open", ""},
		{"original_weak", newSet.ID, "", observed, report.TimeFile, "insufficient_evidence", "observation_time_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := handoffApp(f, tc.snapshot)
			r := old
			r.Devices = []report.Device{old.Devices[0]}
			r.Devices[0].Source.TimeBasis = tc.basis
			if err := a.restoreTimes(t.Context(), r.Devices); err != nil {
				t.Fatal(err)
			}
			proofs, err := a.verifyHandoff(t.Context(), "lab", tc.batch, time.Now(), r, map[string]time.Time{key: tc.minTime})
			got := proofs[id]
			if err != nil || len(proofs) != 1 || got.State != tc.state || got.Reason != tc.reason || !evidence.Digest(got.Evidence).Valid() || got.ObservedAt.IsZero() {
				t.Fatalf("proof: %+v %v", proofs, err)
			}
			if tc.snapshot != before && !got.ObservedAt.Equal(observed) {
				t.Fatalf("wrong observation time %v", got.ObservedAt)
			}
		})
	}
}

func TestVerifyHandoffMixedMembers(t *testing.T) {
	t.Parallel()
	f, first, id := newIssueVerification(t)
	ds := f.inv.All()
	old := handoffOriginal(t, f, first)
	other := f.importConfig(t, ds[0], "version 10.4\nhostname leaf\nclock timezone UTC 0 0\n")
	old.Devices = append(old.Devices, handoffOriginal(t, f, other.ID).Devices...)
	if err := handoffApp(f, "").restoreTimes(t.Context(), old.Devices); err != nil {
		t.Fatal(err)
	}
	second := f.importConfig(t, ds[1], verifyGood)
	batch := originalCollection(t, f, ds[1], verifyGood, time.Now().UTC())
	for _, tc := range []struct{ snapshot, batch string }{{second.ID, ""}, {"", batch}} {
		got, err := handoffApp(f, tc.snapshot).verifyHandoff(t.Context(), "lab", tc.batch, time.Now(), old, nil)
		if err != nil || len(got) != 2 || got[id].State != "config_resolved" {
			t.Fatalf("mixed members: %+v %v", got, err)
		}
		delete(got, id)
		for _, missing := range got {
			if missing.State != "insufficient_evidence" || missing.Evidence != "" || !missing.ObservedAt.IsZero() {
				t.Fatalf("missing member: %+v", missing)
			}
		}
	}
}

func TestVerifyHandoffAtomicFailures(t *testing.T) {
	t.Parallel()
	f, first, _ := newIssueVerification(t)
	old := handoffOriginal(t, f, first)
	ds := f.inv.All()
	set := f.importConfig(t, ds[1], verifyGood)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := handoffApp(f, set.ID).verifyHandoff(ctx, "lab", "", time.Now(), old, nil)
	if !errors.Is(err, context.Canceled) || got != nil {
		t.Fatalf("cancelled: %+v %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(set.ConfigDir(), backup.Target(ds[1]).File), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ snapshot, batch string }{{set.ID, ""}, {strings.Repeat("a", 64), ""}, {"", "missing"}, {"", ""}, {first, "ambiguous"}} {
		got, err = handoffApp(f, tc.snapshot).verifyHandoff(t.Context(), "lab", tc.batch, time.Now(), old, nil)
		if err == nil || got != nil {
			t.Fatalf("failed source returned evidence: %+v %v", got, err)
		}
	}
}

func TestVerifyHandoffPolicyAndIdentity(t *testing.T) {
	t.Parallel()
	f, first, id := newIssueVerification(t)
	old := handoffOriginal(t, f, first)
	host := f.inv.All()[1]
	second := f.importConfig(t, host, verifyGood)
	a := handoffApp(f, second.ID)
	a.config = filepath.Join(t.TempDir(), "waiver.yml")
	const waiver = `policy:
  layers:
    - name: default
  waivers:
    - {id: W1, scope: ["core"], checks: [clock.timezone], reason: lab, owner: ops, expires: 2099-01-01}
`
	if err := os.WriteFile(a.config, []byte(waiver), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.restoreTimes(t.Context(), old.Devices); err != nil {
		t.Fatal(err)
	}
	got, err := a.verifyHandoff(t.Context(), "lab", "", time.Now(), old, nil)
	if err != nil || got[id].State != "policy_changed" || got[id].Reason != "effective_policy_changed" {
		t.Fatalf("policy drift treated as remediation: %+v %v", got, err)
	}
	host.Role = "other"
	batch := originalCollection(t, f, host, verifyGood, time.Now().UTC())
	got, err = handoffApp(f, "").verifyHandoff(t.Context(), "lab", batch, time.Now(), old, nil)
	if err != nil || got[id].State != "policy_changed" || got[id].Reason != "scope_changed" || got[id].Evidence != "" {
		t.Fatalf("wrong inventory scope accepted: %+v %v", got, err)
	}
}

func TestVerifyHandoffMultiDeviceReview(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f, first, id := newIssueVerification(t)
	ds := f.inv.All()
	old := handoffOriginal(t, f, first)
	other := f.importConfig(t, ds[0], "version 10.4\nhostname leaf\nclock timezone UTC 0 0\n")
	old.Devices = append(old.Devices, handoffOriginal(t, f, other.ID).Devices...)
	a := handoffApp(f, "")
	if err := a.restoreTimes(ctx, old.Devices); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(ctx, st, ds); err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC()
	var receipts []backup.FileReceipt
	for i, config := range []string{"version 10.4\nhostname leaf\nclock timezone CST 8 0\n", verifyBad} {
		row, err := backup.Save(ctx, st, ds[i], []byte(config), observed, cache.SourceCollected)
		if err != nil {
			t.Fatal(err)
		}
		row.SessionIdentity, row.CollectionID = cache.IdentityMatched, "synthetic-session"
		receipts = append(receipts, row)
	}
	if err := backup.Finish(ctx, st, receipts); err != nil {
		t.Fatal(err)
	}
	batch, err := environment.PublishBackup(ctx, a.runtimeEnv().DatabaseTarget("lab"), "lab", "baseline", st.Root(), observed.Add(-time.Second), observed)
	if err != nil {
		t.Fatal(err)
	}
	_, set, err := snapshot.ImportSet(ctx, f.profile.CacheDir, "lab", f.inv, st.Root(), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ snapshot, batch string }{{set.ID, ""}, {"", batch}} {
		engine := handoffApp(f, tc.snapshot)
		engine.workers = 2
		got, err := engine.verifyHandoff(ctx, "lab", tc.batch, time.Now(), old, nil)
		if err != nil || len(got) != 2 || got[id].State != "still_open" {
			t.Fatalf("expected original issue to remain open: %+v %v", got, err)
		}
		for finding, proof := range got {
			if !proof.ObservedAt.Equal(observed) || !evidence.Digest(proof.Evidence).Valid() || finding != id && proof.State != "config_resolved" {
				t.Fatalf("wrong proof for %s: %+v", finding, proof)
			}
		}
	}
}
