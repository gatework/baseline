package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/store"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

type testDevice struct {
	preview       func([][]change.Command) error
	config        string
	commits       bool
	accepted      bool
	failSend      bool
	failSave      bool
	saved         bool
	saves, writes int
}

func (d *testDevice) PreflightStages(_ context.Context, batches [][]change.Command) error {
	if d.preview != nil {
		return d.preview(batches)
	}
	return nil
}
func (d *testDevice) Config(context.Context) (string, error) { return d.config, nil }
func fakeProcedure() evidence.Digest                         { return evidence.DigestString("baseline/test/save/v1") }
func (d *testDevice) CheckSave(ctx context.Context, digest evidence.Digest) error {
	if digest != fakeProcedure() {
		return errors.New("changed save procedure")
	}
	return ctx.Err()
}
func (d *testDevice) SaveReviewed(ctx context.Context, digest evidence.Digest, beforeSend func(context.Context) error) (ops.SaveReceipt, error) {
	if err := d.CheckSave(ctx, digest); err != nil {
		return ops.SaveReceipt{}, err
	}
	if err := beforeSend(ctx); err != nil {
		return ops.SaveReceipt{}, err
	}
	return d.Save(ctx)
}
func (d *testDevice) Save(context.Context) (ops.SaveReceipt, error) {
	d.saves++
	if d.failSave {
		return ops.SaveReceipt{Attempted: true, Sent: true, Uncertain: true}, errors.New("save unconfirmed")
	}
	d.saved = true
	return ops.SaveReceipt{Attempted: true, Sent: true, Confirmed: true}, nil
}
func (d *testDevice) Apply(_ context.Context, lines []change.Command) (Ack, error) {
	d.writes++
	if d.failSend {
		return Ack{Accepted: 0}, errors.New("lost acknowledgement")
	}
	d.config = "after"
	d.accepted = true
	return Ack{Accepted: len(lines), Committed: d.commits}, nil
}
func testPlan() remediate.Plan {
	p := remediate.Plan{Schema: remediate.PlanSchema, SavePolicy: 1}
	for _, ip := range []string{"192.0.2.11", "192.0.2.12"} {
		d := device.Device{ID: ip, Name: "switch", Mgmt: netip.MustParseAddr(ip), Vendor: "h3c"}
		a := remediate.Action{Qualification: "synthetic", Rules: []assess.RuleID{"ntp.servers"}, Status: remediate.Ready, Subject: "device:switch", Stages: []remediate.Stage{{Name: "add_targets", ConfigTargets: []string{"192.0.2.200 port=123"}, Commands: change.Commands("ntp-service unicast-server 192.0.2.200"), Verify: "ntp_sync", Rollback: change.Commands("undo ntp-service unicast-server 192.0.2.200")}}}
		p.Devices = append(p.Devices, remediate.DevicePlan{Device: d, Vendor: "comware", SourceTimeBasis: report.TimeObservation, SourceOrigin: cache.SourceCollected, SourceIdentity: cache.IdentityMatched, CapturedAt: time.Unix(100, 0), SaveProcedure: fakeProcedure(), SourceDigest: evidence.DigestString("before"), PolicyDigest: evidence.DigestString("policy"), Actions: []remediate.Action{a}})
		p.Waves = append(p.Waves, []string{ip})
	}
	return seal(p)
}
func seal(p remediate.Plan) remediate.Plan {
	p.Digest = ""
	b, _ := json.Marshal(p)
	p.Digest = string(evidence.DigestOf(b))
	return p
}
func harness(t *testing.T, p remediate.Plan) (Options, map[string]*testDevice) {
	t.Helper()
	devs := map[string]*testDevice{}
	for _, d := range p.Devices {
		devs[d.Device.ID] = &testDevice{config: "before"}
	}
	opt := Options{StateDir: t.TempDir(), Confirm: p.Digest,
		Assess: func(_ context.Context, _ remediate.DevicePlan, config string) (Assessment, error) {
			return func(remediate.Action, *remediate.Stage) (bool, error) { return config == "after", nil }, nil
		},
		Probe: func(_ context.Context, r ProbeRequest) error {
			if r.Phase == "persisted" && !devs[r.Device.ID].saved {
				return ErrNotPersisted
			}
			return nil
		},
		Open: OpenSession{Authorize: func(device.Device) error { return nil }, Open: func(ctx context.Context, d device.Device, fn func(context.Context, Session) error) (error, error) {
			return fn(ctx, devs[d.ID]), nil
		}},
	}
	return opt, devs
}
func TestCanaryStopsAndUncertainIsNeverRepeated(t *testing.T) {
	p := testPlan()
	opt, ds := harness(t, p)
	first := ds[p.Devices[0].Device.ID]
	next := ds[p.Devices[1].Device.ID]
	first.failSend = true
	r, err := Run(t.Context(), p, opt)
	if err == nil || !r.Deployment.Stopped || len(r.Deployment.Pending) != 1 || first.writes != 1 || next.writes != 0 || first.saves != 0 {
		t.Fatalf("unexpected failed run: %+v %v", r, err)
	}
	first.failSend = false
	_, err = Run(t.Context(), p, opt)
	if err == nil || first.writes != 1 {
		t.Fatal("resent an unresolved native block", err)
	}
	opt.VerifyOnly, opt.Origin = true, r.Run
	verified, err := Run(t.Context(), p, opt)
	if err == nil || !verified.Devices[p.Devices[0].Device.ID].Restored || first.writes != 1 || first.saves != 0 {
		t.Fatal("original live state could not be reconciled without resending", verified, err)
	}
	opt.VerifyOnly, opt.Origin = false, ""
	if _, err := Run(t.Context(), p, opt); err != nil || first.writes != 2 || next.writes != 1 {
		t.Fatal("reconciled original state blocked an explicit new run", err)
	}

}
func TestVerifyAndBoundRecovery(t *testing.T) {
	p := testPlan()
	opt, ds := harness(t, p)
	r, err := Run(t.Context(), p, opt)
	if err != nil {
		t.Fatal(r, err)
	}
	id := p.Devices[0].Device.ID
	first := ds[id]
	if first.saves != 1 || !r.Devices[id].BusinessVerified || !r.Devices[id].Persisted {
		t.Fatal(r.Devices[id])
	}
	opt.VerifyOnly, opt.Origin = true, r.Run
	rep, err := Run(t.Context(), p, opt)
	if err != nil {
		t.Fatal(rep, err)
	}
	rec := rep.Devices[id].Recovery
	if rec == nil || rec.Before != evidence.DigestString(first.config) || len(rec.Commands) != 1 || first.writes != 1 || first.saves != 1 {
		t.Fatalf("recovery or read-only check failed: %+v", rep)
	}
	first.config = "unrelated drift"
	rep, err = Run(t.Context(), p, opt)
	if err == nil || rep.Devices[id].Recovery != nil || first.writes != 1 || first.saves != 1 {
		t.Fatal("stale recovery or verify mutated device")
	}
}
func TestBusinessFailureBlocksSaveAndNextWave(t *testing.T) {
	p := testPlan()
	opt, ds := harness(t, p)
	next := ds[p.Devices[1].Device.ID]
	opt.Probe = func(_ context.Context, r ProbeRequest) error {
		if r.Phase == "verify" {
			return errors.New("no synchronised peer")
		}
		return nil
	}
	r, err := Run(t.Context(), p, opt)
	if err == nil || r.Devices[p.Devices[0].Device.ID].Persisted || next.writes != 0 {
		t.Fatal(r, err)
	}
	stage := r.Devices[p.Devices[0].Device.ID].Stages[0]
	if !stage.ConfigVerified || stage.Business != "failed" || stage.Verified {
		t.Fatalf("incorrect evidence receipt %+v", stage)
	}

}
func TestCredentialBindingAndInjection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.json")
	if err := os.WriteFile(path, []byte(`{"monitor@1":"test-token"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p := testPlan()
	a := &p.Devices[0].Actions[0]
	a.Targets = map[assess.RuleID]remediate.Target{"ntp.servers": {CredentialRef: "monitor@1"}}
	cmd := change.Command{Text: "key {{secret:monitor@1}}", Sensitive: true}
	a.Stages[0].Commands = []change.Command{cmd}
	p = seal(p)
	state := t.TempDir()
	if err := BindCredentials(t.Context(), p, state, path); err != nil {
		t.Fatal(err)
	}
	provider := BoundFileResolver(path, state, p.Digest)
	got, err := resolveCommands(t.Context(), provider, []change.Command{cmd})
	if err != nil || got[0].Text != "key test-token" || !got[0].Sensitive {
		t.Fatal("original generation not bound", err)
	}
	if err := os.WriteFile(path, []byte(`{"monitor@1":"new-value"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := provider(t.Context(), "monitor@1"); err == nil {
		t.Fatal("version changed without review")
	}
	if err := BindCredentials(t.Context(), p, state, path); !errors.Is(err, ErrCredentialsUnbound) {
		t.Fatal("original approval rebound", err)
	}
	bad := func(context.Context, string) (string, error) { return "x\nquit", nil }
	if _, err := resolveCommands(t.Context(), bad, []change.Command{cmd}); err == nil {
		t.Fatal("accepted non-token secret")
	}
}
func TestProbeCommandRejectsOversizedOrAmbiguousEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe")
	for _, output := range []string{`{"ok":true}`, `{"ok":false}`, `{"ok":true}{}`, "large"} {
		body := "#!/bin/sh\ncat >/dev/null\nprintf '%s' '" + output + "'\n"
		if output == "large" {
			body = "#!/bin/sh\ncat >/dev/null\nprintf '%5000s' x\n"
		}
		if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		err := ProbeCommand(path)(t.Context(), ProbeRequest{Phase: "verify"})
		if (err == nil) != slices.Contains([]string{`{"ok":true}`}, output) {
			t.Fatalf("unexpected probe %q: %v", output, err)
		}
	}
}

// Migration checks must correlate a secret (never serialized) with the exact
// reviewed community declaration, even with multiple communities on the box.
func TestCommunityMigrationIdentityAndPollGate(t *testing.T) {
	for _, scenario := range []string{"verified", "original_mismatch", "replacement_exists", "poll_failed", "preflight_denied"} {
		t.Run(scenario, func(t *testing.T) {
			p := testPlan()
			p.Devices = p.Devices[:1]
			p.Waves = p.Waves[:1]
			a := &p.Devices[0].Actions[0]
			a.Rules = []assess.RuleID{"snmp.write_community"}
			a.Lines = []int{7}
			a.Subject = "device:switch/snmp-community-ref:line-7"
			tgt := remediate.Target{Approved: true, CredentialRef: "monitor@new", PreviousCredentialRef: "monitor@old", ACL: "2001"}
			a.Targets = map[assess.RuleID]remediate.Target{a.Rules[0]: tgt}
			a.Stages = []remediate.Stage{
				{Name: "add_monitoring_credential", Verify: "snmp_poll", Commands: []change.Command{{Text: "snmp-agent community read simple {{secret:monitor@new}} acl 2001", Sensitive: true}}},
				{Name: "retire_monitoring_credential", Verify: "snmp_poll", Commands: []change.Command{{Text: "undo snmp-agent community {{secret:monitor@old}}", Sensitive: true}}},
			}
			p = seal(p)
			opt, _ := harness(t, p)
			initial := baseline.Community{Line: 7, Write: true, Name: secret.New("orig-private")}
			target := baseline.Community{Line: 8, ACL: "2001", Name: secret.New("new-private")}
			if scenario == "original_mismatch" {
				initial.Line = 9
			}
			native := &migrationDevice{config: "before"}
			previewed := false
			native.preview = func(batches [][]change.Command) error {
				if previewed || native.writes != 0 || len(batches) != 2 || len(batches[0]) != 1 || len(batches[1]) != 1 ||
					!batches[0][0].Sensitive || !batches[1][0].Sensitive || batches[1][0].Text != "undo snmp-agent community orig-private" {
					t.Fatal("expected both resolved, masked stages before any write")
				}
				previewed = true
				if scenario == "preflight_denied" {
					return errors.New("second stage denied")
				}
				return nil
			}
			opt.Open.Open = func(ctx context.Context, _ device.Device, fn func(context.Context, Session) error) (error, error) {
				return fn(ctx, native), nil
			}
			opt.Open.Communities = func(_ context.Context, _ device.Device, text string) ([]baseline.Community, error) {
				switch text {
				case "before":
					if scenario == "replacement_exists" {
						return []baseline.Community{initial, target}, nil
					}
					return []baseline.Community{initial}, nil
				case "prepared":
					return []baseline.Community{initial, target}, nil
				default:
					return []baseline.Community{target}, nil
				}
			}
			opt.CheckCommunity = func(context.Context, device.Device, secret.Secret) error { return nil }
			opt.Resolve = func(_ context.Context, name string) (string, error) {
				if name == "monitor@old" {
					return "orig-private", nil
				}
				return "new-private", nil
			}
			opt.Assess = func(_ context.Context, _ remediate.DevicePlan, _ string) (Assessment, error) {
				return func(a remediate.Action, _ *remediate.Stage) (bool, error) { return a.VerifiedCommunityLine == 8, nil }, nil
			}
			opt.Probe = func(_ context.Context, p ProbeRequest) error {
				if p.Phase == "verify" && scenario == "poll_failed" {
					return errors.New("no poll")
				}
				return nil
			}
			r, err := Run(t.Context(), p, opt)
			sent := 0
			switch scenario {
			case "verified":
				sent = 2
			case "poll_failed":
				sent = 1
			}
			if !previewed && (scenario == "preflight_denied" || sent > 0) {
				t.Fatal("native stage preflight skipped")
			}
			if (err == nil) != (scenario == "verified") || native.writes != sent || native.saved != (scenario == "verified") {
				t.Fatalf("run error %v, expected %d stages, got %+v", err, sent, r)
			}
			body, _ := json.Marshal(r)
			if bytes.Contains(body, []byte("-private")) {
				t.Fatal("credential leaked into receipt")
			}
		})
	}
}

type migrationDevice struct{ testDevice }

func (d *migrationDevice) Apply(_ context.Context, c []change.Command) (Ack, error) {
	d.writes++
	if d.writes == 1 {
		d.config = "prepared"
	} else {
		d.config = "after"
	}
	return Ack{Accepted: len(c)}, nil
}

func TestSaveOnlyRecoveryRequiresPositiveBusinessAndUnchangedReadback(t *testing.T) {
	p := testPlan()
	opt, ds := harness(t, p)
	first := ds[p.Devices[0].Device.ID]
	first.failSave = true
	failed, err := Run(t.Context(), p, opt)
	if err == nil || first.writes != 1 || first.saved {
		t.Fatal("failed save advanced run", err)
	}
	first.failSave = false
	opt.VerifyOnly, opt.Origin = true, failed.Run
	if _, err := Run(t.Context(), p, opt); err == nil || first.saves != 1 || first.writes != 1 {
		t.Fatal("read-only verification attempted to persist", err)
	}
	opt.VerifyOnly, opt.Origin = false, ""
	first.preview = func(batches [][]change.Command) error {
		if len(batches) != 0 {
			t.Fatal("save recovery unexpectedly prepared edits")
		}
		return errors.New("save denied")
	}
	if _, err := Run(t.Context(), p, opt); err == nil || first.saves != 1 || first.writes != 1 {
		t.Fatal("save recovery bypassed preflight", err)
	}
	first.preview = nil
	r, err := Run(t.Context(), p, opt)
	if err != nil || !first.saved || first.saves != 2 || first.writes != 1 {
		t.Fatal("apply did not perform save-only recovery", r, err)
	}
}

// An accepted native block may leave the running configuration unchanged.
func TestReplacementRequiresObservedTargets(t *testing.T) {
	for _, scenario := range []string{"unchanged", "remove_only", "probe_failed", "legacy", "confirmed"} {
		t.Run(scenario, func(t *testing.T) {
			p := testPlan()
			p.Devices = p.Devices[:1]
			p.Waves = p.Waves[:1]
			a := &p.Devices[0].Actions[0]
			a.Stages[0].Name = "configure_targets"
			a.Stages[0].Targets = []string{"192.0.2.200"}
			a.Stages = append(a.Stages, remediate.Stage{Name: "retire_targets", Verify: "ntp_sync", Targets: a.Stages[0].Targets, ConfigTargets: a.Stages[0].ConfigTargets, Commands: change.Commands("undo ntp-service unicast-server 192.0.2.199")})
			if scenario == "remove_only" || scenario == "probe_failed" {
				a.Stages = a.Stages[1:]
			}
			if scenario == "legacy" {
				a.Stages[1].ConfigTargets = nil
			}
			p = seal(p)
			opt, ds := harness(t, p)
			native := ds[p.Devices[0].Device.ID]
			opt.Assess = func(_ context.Context, _ remediate.DevicePlan, config string) (Assessment, error) {
				return func(_ remediate.Action, stage *remediate.Stage) (bool, error) {
					if stage != nil {
						return scenario == "probe_failed" || scenario == "confirmed" && config == "after", nil
					}
					return config == "after", nil
				}, nil
			}
			if scenario == "probe_failed" {
				opt.Probe = func(_ context.Context, r ProbeRequest) error {
					if r.Phase == "verify" {
						return errors.New("replacement unavailable")
					}
					return nil
				}
			}
			rep, err := Run(t.Context(), p, opt)
			stages := rep.Devices[p.Devices[0].Device.ID].Stages
			wantWrites := map[string]int{"unchanged": 1, "confirmed": 2}[scenario]
			if (err == nil) != (scenario == "confirmed") || native.writes != wantWrites || native.saved != (scenario == "confirmed") || (scenario == "unchanged" && (len(stages) != 1 || stages[0].Verified || stages[0].ConfigVerified || stages[0].Business != "pending" || stages[0].Ack.Accepted != 1)) {
				t.Fatalf("writes=%d saved=%t stages=%+v err=%v", native.writes, native.saved, stages, err)
			}
		})
	}
}

func TestReadAssessesAllActionsAgainstOneSnapshot(t *testing.T) {
	p := testPlan()
	d := p.Devices[0]
	d.Actions = append(d.Actions, d.Actions[0])
	snapshots, checks := 0, 0
	s := stageSession{d: d, steps: []stageKey{{0, 0}, {1, 0}}, receipt: &DeviceReceipt{Actions: make(map[int]*ActionReceipt)}}
	s.opt.Assess = func(context.Context, remediate.DevicePlan, string) (Assessment, error) {
		snapshots++
		return func(remediate.Action, *remediate.Stage) (bool, error) { checks++; return true, nil }, nil
	}
	for range 2 {
		if done, err := s.assess(t.Context(), "same content"); !done || err != nil {
			t.Fatalf("done=%t err=%v", done, err)
		}
	}
	if snapshots != 2 || checks != 4 {
		t.Fatalf("snapshots=%d checks=%d", snapshots, checks)
	}
}

func TestRestartBindsPendingToExactReadAndNativeCommit(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		p := testPlan()
		p.Devices, p.Waves = p.Devices[:1], p.Waves[:1]
		p = seal(p)
		opt, ds := harness(t, p)
		id := p.Devices[0].Device.ID
		d := ds[id]
		d.commits = true
		first, err := Run(t.Context(), p, opt)
		if err == nil || d.saves != 0 || d.writes != 1 {
			t.Fatal(first, err)
		}
		files, err := store.OpenExisting(opt.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		path := "pending/" + store.Name(p.Devices[0].Device.Mgmt.String()) + ".json"
		var marker pending
		if err := files.ReadJSON(t.Context(), path, 4096, &marker); err != nil {
			t.Fatal(err)
		}
		if marker.Committed == nil || !*marker.Committed {
			t.Fatal(marker)
		}
		if legacy {
			marker.Committed = nil
			if _, err := files.WriteJSON(t.Context(), path, marker); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := Run(t.Context(), p, opt); err == nil || d.saves != 0 || d.writes != 1 {
			t.Fatal("unconfirmed commit was saved or repeated", err)
		}
		// A device may still satisfy the rule after an unrelated change.
		d.config, d.saved = "different but satisfies policy", true
		opt.Assess = func(context.Context, remediate.DevicePlan, string) (Assessment, error) {
			return func(remediate.Action, *remediate.Stage) (bool, error) { return true, nil }, nil
		}
		opt.VerifyOnly, opt.Origin = true, first.Run
		verified, err := Run(t.Context(), p, opt)
		if err == nil || verified.Devices[id].Persisted || verified.Devices[id].Recovery != nil {
			t.Fatal("unbound state accepted", verified, err)
		}
		if err := files.ReadJSON(t.Context(), path, 4096, &marker); err != nil || marker.Run != first.Run {
			t.Fatal("original marker lost", err)
		}
		d.config = "after"
		if _, err := Run(t.Context(), p, opt); err != nil || d.writes != 1 || d.saves != 0 {
			t.Fatal("verified native commit did not reconcile", err)
		}
	}
}

func TestHistoricalTimeBinding(t *testing.T) {
	t.Parallel()
	p := testPlan()
	p.Devices[0].SourceTimeBasis = report.TimeFile
	if seal(p).Validate() == nil {
		t.Fatal("accepted file time for ready action")
	}
	p.Devices[0].SourceTimeBasis = report.TimeObservation
	p.Devices[0].CapturedAt = time.Now().Add(time.Hour)
	if seal(p).Validate() == nil {
		t.Fatal("accepted future observation")
	}
	p = testPlan()
	p.Schema = 3
	for i := range p.Devices {
		p.Devices[i].SourceTimeBasis = ""
	}
	p = seal(p)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	opt, ds := harness(t, p)
	if _, err := Run(t.Context(), p, opt); err == nil || ds[p.Devices[0].Device.ID].writes != 0 {
		t.Fatal("historical plan became executable")
	}
}
