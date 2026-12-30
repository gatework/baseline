package remediate_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

func sample(tb testing.TB) (report.Report, map[string]*baseline.Posture) {
	tb.Helper()
	raw, err := os.ReadFile("../testdata/backup/LAB1-10-SW01-192.0.2.11.txt")
	if err != nil {
		tb.Fatal(err)
	}
	doc, err := config.Parse(tb.Context(), string(raw), profiles.Comware(), parse.Limits{})
	if err != nil {
		tb.Fatal(err)
	}
	dev := device.Device{ID: "access-1", Mgmt: netip.MustParseAddr("192.0.2.11"), Vendor: "h3c"}
	d := report.Device{Device: dev, Vendor: "comware", Source: report.Source{TimeBasis: report.TimeObservation, Origin: cache.SourceCollected, Identity: cache.IdentityMatched, CapturedAt: time.Unix(100, 0), Status: backup.StatusAvailable, Digest: doc.RawDigest()}, Coverage: evidence.Coverage{}.With(baseline.FacetSNMP, evidence.StatusComplete)}
	var checks []report.Check
	for _, id := range []assess.RuleID{"snmp.community_acl", "snmp.default_community"} {
		checks = append(checks, report.Check{ID: id, Requires: []evidence.Dimension{baseline.FacetSNMP}})
		d.Rules = append(d.Rules, assess.RuleOutcome{Rule: id, State: assess.RuleRan, Findings: 1})
		sub := assess.NewSubject("device", dev.Label()).Child("snmp-community-ref", "line-38")
		if id == "snmp.community_acl" {
			sub = assess.NewSubject("device", dev.Label()).Child("snmp-community", "line-38")
		}
		ref := evidence.SourceRef{Device: dev.ID, Command: "configuration", Digest: doc.RawDigest(), Line: 38}
		d.Results = append(d.Results, report.Result{Finding: assess.Finding{Rule: id, Subject: sub, Evidence: []evidence.SourceRef{ref}}})
	}
	// The declaration is read-only, but write permission was checked.
	checks = append(checks, report.Check{ID: "snmp.write_community", Requires: []evidence.Dimension{baseline.FacetSNMP}})
	d.Rules = append(d.Rules, assess.RuleOutcome{Rule: "snmp.write_community", State: assess.RuleRan})
	return report.Report{SchemaVersion: report.SchemaVersion, Checks: checks, Devices: []report.Device{d}}, map[string]*baseline.Posture{dev.ID: {Device: dev, Config: doc}}
}

func TestReviewedCommunity(t *testing.T) {
	rep, models := sample(t)
	id := rep.Devices[0].Device.ID
	targets := remediate.Targets{id: {"snmp.community_acl": {Subjects: map[string]remediate.Target{"line-38": {Approved: true, CredentialRef: "nms@v2"}}}}}
	render := func(in remediate.RenderInput) remediate.RenderResult {
		if len(in.Rules) != 2 || !in.Targets["snmp.community_acl"].Approved || in.Subject.Key() != "line-38" || !slices.Equal(in.Lines, []int{38}) {
			t.Fatalf("unbound migration %+v", in.Rules)
		}
		return remediate.RenderResult{Status: remediate.Ready, Stages: []remediate.Stage{{Name: "replace", Verify: "snmp_poll", Commands: []change.Command{{Text: "snmp-agent community read simple {{secret:nms@v2}}", Sensitive: true}}}}}
	}
	plan, err := remediate.Build(&rep, rep, models, render, targets)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Devices[0].Actions) != 1 || len(plan.Waves) != 1 || !slices.Equal(plan.Waves[0], []string{id}) {
		t.Fatal("expected one reviewed device and one grouped migration")
	}
	a := plan.Devices[0].Actions[0]
	d := rep.Devices[0]
	if !a.Actionable(d) || a.Satisfied(d) {
		t.Fatal("migration unexpectedly resolved")
	}
	a.VerifiedCommunityLine = 40
	if !a.Satisfied(d) {
		t.Fatal("independent target must not fail due to another community")
	}
	a.VerifiedCommunityLine = 38
	if a.Satisfied(d) {
		t.Fatal("still failing declaration")
	}
	d.Results = slices.Clone(d.Results)
	d.Results[0].Waiver = &report.Waiver{ID: "waived"}
	if a.Actionable(d) {
		t.Fatal("partial waiver cannot authorize a compound migration")
	}
	plan.Devices[0].Actions[0].Stages[0].Commands[0].Text = "other"
	if !errors.Is(plan.Validate(), remediate.ErrInvalid) {
		t.Fatal("edited commands accepted")
	}
}

func TestPlanRejectsMismatchedModelBeforeRendering(t *testing.T) {
	t.Parallel()

	// A shared template may produce identical bytes across different devices
	// or logical views. Matching the inventory key alone cannot bind a model.
	for name, change := range map[string]func(*device.Device){
		"address":  func(d *device.Device) { d.Mgmt = netip.MustParseAddr("192.0.2.12") },
		"view":     func(d *device.Device) { d.Labels = map[string]string{"view": "other"} },
		"platform": func(d *device.Device) { d.Platform = "ios" },
		"owner":    func(d *device.Device) { d.ExecutionOwner = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rep, models := sample(t)
			model := models[rep.Devices[0].Device.ID]
			model.Version = "other-version"
			change(&model.Device)

			render := func(remediate.RenderInput) remediate.RenderResult {
				t.Error("renderer reached with an unrelated model")
				return remediate.RenderResult{Status: remediate.Manual}
			}
			plan, err := remediate.Build(&rep, rep, models, render)
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.Devices) != 1 || len(plan.Waves) != 0 {
				t.Fatal("expected one unscheduled device")
			}
			d := plan.Devices[0]
			if d.Version != "" || d.StateDigest != "" {
				t.Error("unrelated model metadata retained")
			}
			if len(d.Actions) != 1 || d.Actions[0].Status != remediate.Blocked ||
				d.Actions[0].Reason != "source_model_mismatch" {
				t.Fatal("mismatched model was not blocked")
			}
		})
	}
}

func TestReplayEligibility(t *testing.T) {
	rep, models := sample(t)
	saved := rep
	saved.Devices = slices.Clone(rep.Devices)
	saved.Devices[0].Source.Digest = evidence.DigestString("different")
	plan, err := remediate.Build(&saved, rep, models, nil)
	if err != nil || plan.Devices[0].Actions[0].Reason != "report_source_mismatch" || len(plan.Waves) != 0 {
		t.Fatalf("drift: %v", err)
	}
	id := rep.Devices[0].Device.ID
	for _, targets := range []remediate.Targets{
		{"different": {"snmp.community_acl": {}}},
		{id: {"ntp.servers": {}}},
		{id: {"snmp.community_acl": {CredentialRef: "plaintext"}}},
		{id: {"snmp.community_acl": {Subjects: map[string]remediate.Target{"line-88": {Approved: true}}}}},
	} {
		if _, err := remediate.Build(&rep, rep, models, nil, targets); !errors.Is(err, remediate.ErrInvalid) {
			t.Fatal("invalid override accepted")
		}
	}
	rep.Devices[0].Coverage = rep.Devices[0].Coverage.With(baseline.FacetSNMP, evidence.StatusPartial)
	plan, err = remediate.Build(&rep, rep, models, nil)
	if err != nil || plan.Devices[0].Actions[0].Status != remediate.Blocked || len(plan.Waves) != 0 {
		t.Fatalf("partial: %v", err)
	}
}

func TestOneReplacementCannotRetireTwoDeclarations(t *testing.T) {
	r, models := sample(t)
	d := &r.Devices[0]
	other := d.Results[0]
	other.Finding.Evidence = slices.Clone(other.Finding.Evidence)
	other.Finding.Evidence[0].Line = 39
	other.Finding.Subject = assess.NewSubject("device", d.Device.Label()).Child("snmp-community", "line-39")
	d.Results = append(d.Results, other)
	d.Rules[0].Findings++
	targets := remediate.Targets{d.Device.ID: {"snmp.community_acl": {Approved: true, CredentialRef: "new@v2", PreviousCredentialRef: "old@v1"}}}
	render := func(remediate.RenderInput) remediate.RenderResult {
		return remediate.RenderResult{Status: remediate.Ready, Stages: []remediate.Stage{{
			Name: "migrate", Verify: "snmp_poll", Commands: []change.Command{{Text: "snmp-agent community read simple {{secret:new@v2}}", Sensitive: true}},
		}}}
	}
	plan, err := remediate.Build(&r, r, models, render, targets)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Devices[0].Actions) != 2 || len(plan.Waves) != 0 {
		t.Fatal("overlapping credentials scheduled")
	}
	for _, a := range plan.Devices[0].Actions {
		if a.Status != remediate.Blocked || a.Reason != "conflicting_repairs" || len(a.Stages) != 0 {
			t.Fatal("unresolved conflicting migration")
		}
	}
}

func TestManualRecheckEvidence(t *testing.T) {
	rep, models := sample(t)
	old := rep.Devices[0]
	check := rep.Checks[:1]
	for _, tc := range []struct {
		name, want string
		update     func(*report.Device)
	}{
		{"object missing", "insufficient_evidence", func(d *report.Device) { d.Results = nil }},
		{"coverage partial", "insufficient_evidence", func(d *report.Device) { d.Coverage = d.Coverage.With(baseline.FacetSNMP, evidence.StatusPartial) }},
		{"policy disabled", "policy_changed", func(d *report.Device) {
			d.Policy = map[assess.RuleID]assess.RulePolicy{check[0].ID: {Enabled: new(false)}}
		}},
		{"waived", "waived", func(d *report.Device) { d.Results[0].Waiver = &report.Waiver{ID: "exception"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fresh := old
			fresh.Results = slices.Clone(old.Results)
			tc.update(&fresh)
			rows := remediate.Recheck(old, fresh, models[old.Device.ID], check, check)
			if len(rows) != 1 || rows[0].State != tc.want {
				t.Fatalf("%+v", rows)
			}
		})
	}
}

func TestDistinctAndLegacyRecheckReceipts(t *testing.T) {
	rep, models := sample(t)
	old := rep.Devices[0]
	model := models[old.Device.ID]
	model.AAA.Groups = []baseline.ServerGroup{{Name: "lab", Servers: []baseline.Server{
		{Function: "authentication", Host: "192.0.2.1", Rank: baseline.RankPrimary},
		{Function: "accounting", Host: "192.0.2.2", Rank: baseline.RankSecondary},
	}}}
	c := report.Check{ID: "aaa.server_rank"}
	checks := []report.Check{c}
	old.Rules = []assess.RuleOutcome{{Rule: c.ID, State: assess.RuleRan}}
	sub := assess.NewSubject("device", old.Device.Label()).Child("aaa-group", "lab")
	finding := func(fn string) report.Result {
		return report.Result{Finding: assess.Finding{Rule: c.ID, Subject: sub, Fields: []evidence.Field{{Key: "function", Value: fn}}}}
	}
	old.Results = []report.Result{finding("authentication"), finding("accounting")}
	now := old
	now.Source.CapturedAt = old.Source.CapturedAt.Add(time.Hour)
	now.Results = []report.Result{finding("accounting")}
	now.Objects = map[assess.RuleID][]report.Object{c.ID: {
		{Subject: report.FindingObjectKey(old.Results[0].Finding), Status: report.StatusPass},
		{Subject: report.FindingObjectKey(old.Results[1].Finding), Status: report.StatusFail},
	}}
	rows := remediate.Recheck(old, now, model, checks, checks)
	if len(rows) != 2 || rows[0].Deviation != "function=authentication" || rows[0].State != "config_resolved" || rows[1].Deviation != "function=accounting" || rows[1].State != "still_open" {
		t.Fatalf("partially corrected association: %+v", rows)
	}
	now.Results[0].Waiver = &report.Waiver{ID: "exception"}
	rows = remediate.Recheck(old, now, model, checks, checks)
	if rows[0].State != "config_resolved" || rows[1].State != "waived" {
		t.Fatalf("separate waiver: %+v", rows)
	}
	old.Results[0].Finding.Fields = nil
	old.Results[1].Finding.Fields = nil
	rows = remediate.Recheck(old, now, model, checks, checks)
	if len(rows) != 1 || rows[0].PriorCount != 2 || rows[0].WaivedCount != 1 || rows[0].State != "waived" {
		t.Fatalf("legacy grouping: %+v", rows)
	}
}

func TestRecheckOneOfTwoMissingEndpoints(t *testing.T) {
	rep, models := sample(t)
	old := rep.Devices[0]
	c := report.Check{ID: "ntp.servers"}
	checks := []report.Check{c}
	old.Rules = []assess.RuleOutcome{{Rule: c.ID, State: assess.RuleRan}}
	sub := assess.NewSubject("device", old.Device.Label()).Child("ntp", "servers")
	const first = "192.0.2.21"
	const second = "192.0.2.22"
	expected := first + " > " + second
	missing := func(actual string, hosts ...string) report.Result {
		fields := []evidence.Field{{Key: "problem", Value: "missing"}}
		for _, host := range hosts {
			fields = append(fields, evidence.Field{Key: "endpoint", Value: host})
		}
		return report.Result{Finding: assess.Finding{Rule: c.ID, Subject: sub, Fields: fields, Expected: expected, Actual: actual}}
	}
	now := old
	now.Source.CapturedAt = old.Source.CapturedAt.Add(time.Hour)
	now.Results = []report.Result{missing(first, second)}
	for _, test := range []struct {
		name  string
		prior report.Result
	}{
		{"structured endpoints", missing("", first, second)}, {"historical address list", missing("")},
	} {
		t.Run(test.name, func(t *testing.T) {
			old.Results = []report.Result{test.prior}
			rows := remediate.Recheck(old, now, models[old.Device.ID], checks, checks)
			if len(rows) != 2 || rows[0].Endpoint != first || rows[0].State != "config_resolved" || rows[1].Endpoint != second || rows[1].State != "still_open" || rows[1].OpenCount != 1 {
				t.Fatalf("unexpected endpoint receipts: %+v", rows)
			}
		})
	}
}

func TestReplayBindsEffectiveRuleDefinition(t *testing.T) {
	rep, models := sample(t)
	d := rep.Devices[0]
	rep.Checks[0].Definition = evidence.DigestString("original condition")
	saved := rep
	saved.Checks = slices.Clone(rep.Checks)
	rep.Checks[0].Definition = evidence.DigestString("updated condition")
	p, err := remediate.Build(&saved, rep, models, nil)
	if err != nil || len(p.Waves) != 0 || p.Devices[0].Actions[0].Reason != "report_policy_mismatch" {
		t.Fatal(p, err)
	}
	rows := remediate.Recheck(d, d, models[d.Device.ID], saved.Checks[:1], rep.Checks[:1])
	if len(rows) != 1 || rows[0].State != "policy_changed" {
		t.Fatal(rows)
	}
	// A legacy record can still demonstrate the same unresolved finding.
	saved.Checks[0].Definition = ""
	rows = remediate.Recheck(d, d, models[d.Device.ID], saved.Checks[:1], rep.Checks[:1])
	if len(rows) != 1 || rows[0].State != "still_open" {
		t.Fatal(rows)
	}
}

func TestBuildStreamBindsSourceAndSchedule(t *testing.T) {
	t.Parallel()
	rep, models := sample(t)
	first := rep.Devices[0]
	second := first
	second.Device.ID = "access-2"
	second.Device.Mgmt = netip.MustParseAddr("192.0.2.12")
	second.Results = slices.Clone(first.Results)
	for i := range second.Results {
		f := &second.Results[i].Finding
		f.Evidence = slices.Clone(f.Evidence)
		f.Evidence[0].Device = second.Device.ID
	}
	model := *models[first.Device.ID]
	model.Device = second.Device
	models[second.Device.ID] = &model
	second.Source.Origin = cache.SourceReused
	rep.Devices = []report.Device{second, first}
	render := func(remediate.RenderInput) remediate.RenderResult {
		return remediate.RenderResult{Status: remediate.Ready, Stages: []remediate.Stage{{Name: "test", Verify: "test", Commands: change.Commands("test")}}}
	}
	got, err := remediate.BuildStream(t.Context(), nil, nil, render, func(visit func(report.Device, *baseline.Posture, []report.Check) error) error {
		var wg sync.WaitGroup
		errs := make([]error, len(rep.Devices))
		for i, d := range rep.Devices {
			wg.Go(func() { errs[i] = visit(d, models[d.Device.ID], rep.Checks) })
		}
		wg.Wait()
		return errors.Join(errs...)
	})
	if err != nil {
		t.Fatal(err)
	}
	expected, err := remediate.Build(nil, rep, models, render)
	if err != nil || got.Digest != expected.Digest {
		t.Fatalf("stream differs %v, got %s want %s", err, got.Digest, expected.Digest)
	}
	if len(got.Waves) != 1 || !slices.Equal(got.Waves[0], []string{first.Device.ID}) || got.Devices[1].Actions[0].Status != remediate.Manual {
		t.Fatalf("unverified source entered deployment: %+v", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := remediate.BuildContext(ctx, nil, rep, models, render); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestPlanDigestIncludesOnlyReviewedBatches(t *testing.T) {
	t.Parallel()
	rep, models := sample(t)
	rep.Devices[0].Source.BatchID = "local"
	rep.Devices[0].PeerCollections = []string{"peer", "local", "peer"}
	p, err := remediate.Build(nil, rep, models, nil)
	if err != nil || !slices.Equal(p.Collections, []string{"local", "peer"}) {
		t.Fatalf("collections %v %v", p.Collections, err)
	}
	p.Collections[0] = "another"
	if !errors.Is(p.Validate(), remediate.ErrInvalid) {
		t.Fatal("substituted batch accepted")
	}
}

func TestIncompleteCommunityReviewDoesNotRender(t *testing.T) {
	t.Parallel()
	rep, models := sample(t)
	// The omitted outcome had no open finding, but the migration would still
	// replace the complete declaration, including its access mode.
	rep.Devices[0].Rules = rep.Devices[0].Rules[:2]
	plan, err := remediate.Build(nil, rep, models, func(remediate.RenderInput) remediate.RenderResult {
		t.Fatal("rendered migration with incomplete permission review")
		return remediate.RenderResult{}
	})
	if err != nil || len(plan.Devices) != 1 || len(plan.Devices[0].Actions) != 1 || plan.Devices[0].Actions[0].Status != remediate.Blocked {
		t.Fatalf("incomplete community review: %v", err)
	}
}
