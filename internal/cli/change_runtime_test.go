package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/internal/repairfile"
	"github.com/gatework/baseline/remediate"
)

type clockFixture struct {
	boundFixture
	root, state  string
	registration deploy.Report
	device       device.Device
	good         string
}

func newClockFixture(t *testing.T) clockFixture {
	t.Helper()
	f, _, rows := previewFixture(t, "ntp.servers", timeRepairConfig, timeRepairPolicy)
	preview := f.preview(t, rows[0].Finding)
	return registerClockFixture(t, f, preview.ScopeDigest, preview.Required)
}

func registerClockFixture(t *testing.T, f boundFixture, scope string, findings []string) clockFixture {
	t.Helper()
	args := []string{"change", "--plan", "--from", "shift", "--scope-sha256", scope}
	for _, fid := range findings {
		args = append(args, "--finding-id", fid)
	}
	code, body := f.command(t, args...)
	var doc struct{ Result planSummary }
	if code != 0 || json.Unmarshal(body, &doc) != nil {
		t.Fatalf("plan: %d %.500s", code, body)
	}
	id := doc.Result.Digest
	code, body = f.command(t, "change", "--register-manual", id, "--confirm", id, "--ticket", "LAB-42", "--offline")
	var reg struct{ Result deploy.Report }
	if code != 0 || json.Unmarshal(body, &reg) != nil {
		t.Fatalf("register: %d %.500s", code, body)
	}
	a := &app{env: f.Env, stateEnvironment: "lab"}
	good := strings.NewReplacer("198.51.100.10", "198.51.100.12", "198.51.100.11", "198.51.100.13").Replace(timeRepairConfig)
	return clockFixture{f, a.runtimeEnv().DatabaseTarget("lab"), a.remediationState(), reg.Result, f.inv.All()[1], good}
}

type clockReadback struct {
	deploy.Session
	raw string
}

func (r clockReadback) Config(context.Context) (string, error) { return r.raw, nil }

func (f clockFixture) verify(t *testing.T) deploy.Report {
	t.Helper()
	ctx := t.Context()
	plan, err := repairfile.ByDigest(ctx, f.state, f.registration.Plan)
	if err != nil {
		t.Fatal(err)
	}
	opt := deploy.Options{StateDir: f.state, VerifyOnly: true, Origin: f.registration.Run,
		Assess: func(_ context.Context, _ remediate.DevicePlan, config string) (deploy.Assessment, error) {
			return func(remediate.Action, *remediate.Stage) (bool, error) { return config == f.good, nil }, nil
		},
		Probe: func(context.Context, deploy.ProbeRequest) error { return nil },
		Open: deploy.OpenSession{
			Authorize: func(device.Device) error { return nil },
			Fingerprint: func(ctx context.Context, d device.Device, raw string) (evidence.Digest, error) {
				return bootstrap.ReadbackFingerprint(ctx, d, raw, nil)
			},
			Open: func(ctx context.Context, _ device.Device, fn func(context.Context, deploy.Session) error) (error, error) {
				return fn(ctx, clockReadback{raw: f.good}), nil
			},
		},
	}
	v, err := deploy.Run(ctx, plan, opt)
	if err != nil || v.Status != "complete" {
		t.Fatalf("verification failed %s: %v", v.Status, err)
	}
	if err = environment.IndexChange(ctx, f.root, "lab", "baseline", v.Plan, v.Run, v.Status); err != nil {
		t.Fatal(err)
	}
	return v
}

func (f clockFixture) publish(t *testing.T, id, raw string, at time.Time) {
	t.Helper()
	module, command, dim := "baseline", "running-config", evidence.Dimension("configuration")
	if raw == "" {
		module, command, dim, raw = "swtele", "display ntp-service status", "ntp", "Clock status: synchronized\n"
	}
	output := capture.Output{Command: command, Raw: raw, RecordedAt: at, CollectionID: id, Identity: cache.IdentityMatched}
	cmd := cache.CommandReceipt{Command: command, Digest: output.Digest(), ObservedAt: at, Source: cache.SourceCollected, CollectionID: id, Identity: cache.IdentityMatched}
	d := cache.SummarizeCommands(dim, []cache.CommandReceipt{cmd})
	r := cache.Receipt{Device: f.device, Source: cache.SourceCollected, Identity: cache.IdentityMatched, LastAttempt: at, Stored: true, BatchStored: true, Dimensions: []cache.DimensionReceipt{d}}
	m := environment.Member{Device: f.device, Receipt: r, Capture: capture.Capture{Host: f.device.Mgmt, DeviceKey: r.DeviceKey(), Outputs: []capture.Output{output}}}
	if err := environment.Publish(t.Context(), f.root, "lab", environment.Collection{ID: id, Module: module, Started: at, Finished: at, Devices: []environment.Member{m}}); err != nil {
		t.Fatal(err)
	}
}

func (f clockFixture) accept(t *testing.T, reason string, extra ...string) clockOutcome {
	t.Helper()
	code, body := f.command(t, append([]string{"change", "--verify-runtime", f.registration.Run, "--offline"}, extra...)...)
	var doc struct{ Result clockOutcome }
	want := ExitIncomplete
	if reason == "" {
		want = ExitOK
	}
	if code != want || json.Unmarshal(body, &doc) != nil || doc.Result.Reason != reason {
		t.Fatalf("want %q: code=%d %.1300s", reason, code, body)
	}
	for _, token := range []string{"198.51.", "ntp-service", "sysname", f.Home, "Clock status:"} {
		if bytes.Contains(body, []byte(token)) {
			t.Fatalf("disclosed %s", token)
		}
	}
	return doc.Result
}

func TestClockAcceptanceByRegistration(t *testing.T) {
	t.Parallel()
	f := newClockFixture(t)
	calls := 0
	f.InspectClock = func(_ context.Context, cfg, run replay.Request) (string, string, string, error) {
		calls++
		if cfg.Ref.ID != "cfg" || run.DeviceKey != cfg.DeviceKey {
			t.Fatal("unpinned decoder input")
		}
		if run.Ref.ID == "bad" {
			return "unsynchronized", "unknown", "", nil
		}
		return "synchronized", "matched", "", nil
	}
	f.accept(t, "awaiting_verification")
	v := f.verify(t)
	at := v.RecordedAt
	f.Now = func() time.Time { return at.Add(10 * time.Minute) }
	f.publish(t, "cfg", f.good, at.Add(time.Microsecond))
	f.publish(t, "bad", "", at.Add(2*time.Microsecond))
	f.accept(t, "clock_not_synchronized")
	f.publish(t, "good", "", at.Add(3*time.Microsecond))
	if out := f.accept(t, "multiple_pairs"); len(out.Candidates) != 2 || calls != 1 {
		t.Fatalf("ambiguous: %+v, calls=%d", out, calls)
	}
	pins := []string{"--configuration-id", "cfg", "--runtime-id", "good"}
	out := f.accept(t, "", pins...)
	if out.Verification != v.Run || out.Status != "verified" || out.Evidence == nil || !evidence.Digest(out.Receipt).Valid() {
		t.Fatalf("clock result: %+v", out)
	}
	if reused := f.accept(t, ""); reused.Receipt != out.Receipt || calls != 2 {
		t.Fatalf("idempotency: %+v, calls=%d", reused, calls)
	}
	if code, _ := f.command(t, "change", "--verify-runtime", f.registration.Run, "--configuration-id", "cfg", "--runtime-id", "bad"); code != ExitUsage {
		t.Fatal("replaced acceptance")
	}
	code, body := f.command(t, "change", "--show", f.registration.Run)
	var doc struct{ Result registrationStatus }
	if code != ExitOK || json.Unmarshal(body, &doc) != nil || len(doc.Result.Progress) != 1 || doc.Result.Progress[0].Reason != "verified" || doc.Result.Progress[0].RuntimeReceipt != out.Receipt || calls != 2 {
		t.Fatalf("status: %d %.1000s", code, body)
	}
}

func (f clockFixture) progress(t *testing.T, reason string) manualProgress {
	t.Helper()
	code, body := f.command(t, "change", "--show", f.registration.Run)
	var doc struct{ Result registrationStatus }
	wantCode := ExitOK
	if reason == "receipt_unverified" {
		wantCode = ExitIncomplete
	}
	if code != wantCode || json.Unmarshal(body, &doc) != nil || len(doc.Result.Progress) != 1 || doc.Result.Progress[0].Reason != reason {
		t.Fatalf("expected %s, got %d %.1200s", reason, code, body)
	}
	return doc.Result.Progress[0]
}

func matchedClock(context.Context, replay.Request, replay.Request) (string, string, string, error) {
	return "synchronized", "matched", "", nil
}

func TestClockAcceptanceRequiresLocalAction(t *testing.T) {
	t.Parallel()
	f := newClockFixture(t)
	reg := f.registration.Run
	if code, _ := f.command(t, "change", "--verify-runtime", reg); code != ExitUsage {
		t.Fatal("standalone admitted receipt")
	}
	f.InspectClock = matchedClock
	remote := f
	remote.OperatorEnvironment = "lab"
	if code, _ := remote.command(t, "change", "--verify-runtime", reg); code == ExitOK {
		t.Fatal("operator admitted receipt")
	}
	for _, args := range [][]string{
		{"--verify-runtime", reg, "--runtime-id", "ntp"},
		{"--verify-runtime", reg, "--configuration-id", "cfg", "--runtime-id", "cfg"},
		{"--verify-runtime", reg, "--select", "id=b"},
		{"--verify-runtime", reg, "--show", reg},
		{"--verify-runtime", reg, "--live"},
		{"--verify-runtime", reg, "--device-key", string(evidence.DigestString("other"))},
		{"--verify-runtime", f.registration.Plan},
		{"--show", reg, "--configuration-id", "cfg", "--runtime-id", "ntp"},
	} {
		if code, body := f.command(t, append([]string{"change"}, args...)...); code != ExitUsage {
			t.Fatalf("unexpected %d for %v: %.400s", code, args, body)
		}
	}
	f.progress(t, "awaiting_verification")
}

func TestClockAcceptanceRequiresFreshBoundEvidence(t *testing.T) {
	t.Parallel()
	f := newClockFixture(t)
	v := f.verify(t)
	ctx := t.Context()
	f.InspectClock = matchedClock
	at := v.RecordedAt
	f.publish(t, "before", f.good, at.Add(-time.Minute))
	f.publish(t, "wrong", timeRepairConfig, at.Add(time.Microsecond))
	f.publish(t, "early", "", at.Add(2*time.Microsecond))
	f.publish(t, "cfg", f.good, at.Add(3*time.Microsecond))
	f.publish(t, "ntp", "", at.Add(4*time.Microsecond))
	f.progress(t, "runtime_pending")
	pins := func(c, r string) []string { return []string{"--configuration-id", c, "--runtime-id", r} }
	f.accept(t, "before_verification", pins("before", "ntp")...)
	f.accept(t, "configuration_changed", pins("wrong", "ntp")...)
	f.accept(t, "before_recheck", pins("cfg", "early")...)
	f.accept(t, "member_unavailable", pins("cfg", "missing")...)
	f.Now = func() time.Time { return at.Add(72 * time.Hour) }
	f.accept(t, "stale_evidence", pins("cfg", "ntp")...)
	f.Now = time.Now
	f.InspectClock = func(context.Context, replay.Request, replay.Request) (string, string, string, error) {
		return "synchronized", "mismatch", "", nil
	}
	f.accept(t, "clock_source_unverified")
	f.progress(t, "runtime_pending")
	f.InspectClock = matchedClock
	key := cache.DeviceKey(f.device, "")
	out := f.accept(t, "", "--device-key", key)
	if out.Evidence.Configuration != "cfg" || out.Evidence.Runtime != "ntp" {
		t.Fatalf("not the sole eligible pair: %+v", out)
	}
	layout := (&app{env: f.Env}).runtimeEnv()
	layout.App = "swtele"
	changes := layout.ChangeRoot("lab")
	for _, end := range []time.Time{{}, time.Now()} {
		if err := environment.RecordChangeBoundary(ctx, changes, "subsequent", []device.Device{f.device}, end, nil); err != nil {
			t.Fatal(err)
		}
		f.progress(t, "verification_incomplete")
	}
}

func TestClockReceiptDetectsModifiedProof(t *testing.T) {
	t.Parallel()
	f := newClockFixture(t)
	v := f.verify(t)
	f.InspectClock = matchedClock
	f.publish(t, "cfg", f.good, v.RecordedAt.Add(time.Microsecond))
	f.publish(t, "ntp", "", v.RecordedAt.Add(2*time.Microsecond))
	out := f.accept(t, "")
	f.InspectClock = nil
	f.Now = func() time.Time { return v.RecordedAt.Add(72 * time.Hour) }
	p := f.progress(t, "verified")
	p.runtimeKey = out.Key
	ctx := t.Context()
	s, err := store.OpenExisting(f.state)
	if err != nil {
		t.Fatal(err)
	}
	name := p.clockPath(f.registration.Plan)
	var r clockReceipt
	if _, err = loadField(ctx, s, name, &r); err != nil {
		t.Fatal(err)
	}
	r.Actor = "different"
	if err = publishField(ctx, s, name, r); err != nil {
		t.Fatal(err)
	}
	if got := f.progress(t, "receipt_unverified"); got.RuntimeReceipt != "" || got.Runtime == "verified" {
		t.Fatal("edited receipt accepted")
	}
}

func (f clockFixture) recordChange(t *testing.T, appName string, at time.Time) {
	t.Helper()
	layout := (&app{env: f.Env}).runtimeEnv()
	layout.App = appName
	for _, end := range []time.Time{{}, at} {
		if err := environment.RecordChangeBoundary(t.Context(), layout.ChangeRoot("lab"), "intervening", []device.Device{f.device}, end, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestClockAcceptanceInterveningChange(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, owner string
		pins        []string
	}{
		{"automatic", "baseline", nil},
		{"explicit", "swtele", []string{"--configuration-id", "cfg", "--runtime-id", "ntp"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newClockFixture(t)
			f.InspectClock = matchedClock
			at := f.verify(t).RecordedAt
			f.recordChange(t, tc.owner, at.Add(time.Microsecond))
			f.publish(t, "cfg", f.good, at.Add(2*time.Microsecond))
			f.publish(t, "ntp", "", at.Add(3*time.Microsecond))
			f.accept(t, "verification_incomplete", tc.pins...)
			if p := f.progress(t, "verification_incomplete"); p.Next != "verify_change" || p.RuntimeReceipt != "" {
				t.Fatalf("expected a fresh verification: %+v", p)
			}

			// The same configuration fingerprint cannot renew earlier service
			// and persistence evidence. A new verification and pair can.
			at = f.verify(t).RecordedAt
			f.publish(t, "fresh-cfg", f.good, at.Add(time.Microsecond))
			f.publish(t, "fresh-ntp", "", at.Add(2*time.Microsecond))
			f.accept(t, "")
			f.progress(t, "verified")
		})
	}
}

func TestClockAcceptanceLateBoundary(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"during-inspection", "after-receipt"} {
		t.Run(when, func(t *testing.T) {
			t.Parallel()
			f := newClockFixture(t)
			at := f.verify(t).RecordedAt
			f.publish(t, "cfg", f.good, at.Add(2*time.Microsecond))
			f.publish(t, "ntp", "", at.Add(3*time.Microsecond))
			change := func() { f.recordChange(t, "swtele", at.Add(time.Microsecond)) }
			if when == "during-inspection" {
				f.InspectClock = func(ctx context.Context, cfg, run replay.Request) (string, string, string, error) {
					change()
					return matchedClock(ctx, cfg, run)
				}
				f.accept(t, "verification_incomplete")
			} else {
				f.InspectClock = matchedClock
				f.accept(t, "")
				change()
			}
			if p := f.progress(t, "verification_incomplete"); p.RuntimeReceipt != "" || p.Runtime == "verified" {
				t.Fatal("accepted a clock reading across another device change")
			}
		})
	}
}

func TestClockReviewBoundaryAtVerification(t *testing.T) {
	t.Parallel()
	f := newClockFixture(t)
	at := f.verify(t).RecordedAt
	f.publish(t, "cfg", f.good, at.Add(time.Microsecond))
	f.publish(t, "ntp", "", at.Add(2*time.Microsecond))
	h := bootstrap.History{Environment: "lab", DatabaseRoot: f.root, Members: f.inv}
	sel := bootstrap.RuntimeSelection{At: at.Add(time.Minute), Layout: (&app{env: f.Env}).runtimeEnv()}
	q := bootstrap.ClockReview{Device: remediate.DevicePlan{Device: f.device}, Observed: evidence.DigestString(f.good), VerifiedAt: at, Inspect: matchedClock}
	if out, err := h.CheckClock(t.Context(), sel, q); err != nil || out.Reason != "" || out.Evidence == nil {
		t.Fatalf("valid pair: %+v, %v", out, err)
	}
	f.recordChange(t, "baseline", at)
	if out, err := h.CheckClock(t.Context(), sel, q); err != nil || out.Reason != "verification_incomplete" || out.Evidence != nil {
		t.Fatalf("ambiguous write order: %+v, %v", out, err)
	}
}

func TestClockAcceptanceFollowupEnvironment(t *testing.T) {
	t.Parallel()
	f := newClockFixture(t)
	f.InspectClock = matchedClock
	var out bytes.Buffer
	f.Stdout, f.Stderr = &out, &out
	args := []string{"change", "--environment", "lab", "--verify-runtime", f.registration.Run, "--offline"}
	if code := Run(t.Context(), args, f.Env); code != ExitIncomplete || !strings.Contains(out.String(), "change --show "+f.registration.Run+" --environment lab") {
		t.Fatalf("lost environment: %d %s", code, out.String())
	}
}
