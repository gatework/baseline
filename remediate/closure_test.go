package remediate_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

func TestRecheckRequiresNewVerifiedEvidenceForClosure(t *testing.T) {
	t.Parallel()
	rep, models := sample(t)
	old := rep.Devices[0]
	old.Source.Environment = "lab"
	old.Source.BatchID = "previous"
	old.Source.Snapshot = evidence.DigestString("first")
	model := models[old.Device.ID]
	model.SNMP.State = baseline.StateEnabled
	const id = "snmp.trap_hosts"
	checks := []report.Check{{ID: id, Requires: []evidence.Dimension{baseline.FacetSNMP}}}
	old.Rules = []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}}
	old.Results = []report.Result{{Finding: assess.Finding{Rule: id, Subject: assess.NewSubject("device", old.Device.Label()).Child("snmp-trap", "servers")}}}
	tests := map[string]func(*report.Device){
		"future":             func(d *report.Device) { d.Source.CapturedAt = time.Now().Add(time.Hour) },
		"verified":           func(*report.Device) {},
		"file_time":          func(d *report.Device) { d.Source.TimeBasis = report.TimeFile },
		"batch_time":         func(d *report.Device) { d.Source.TimeBasis = report.TimeBatch },
		"unknown_time":       func(d *report.Device) { d.Source.TimeBasis = "opaque" },
		"missing_time_basis": func(d *report.Device) { d.Source.TimeBasis = "" },
		"unbound_model":      func(d *report.Device) { d.Source.Digest = evidence.DigestString("other configuration") },
		"missing_time":       func(d *report.Device) { d.Source.CapturedAt = time.Time{} },
		"same_snapshot": func(d *report.Device) {
			d.Source.Snapshot = old.Source.Snapshot
			d.Source.Identity = ""
			d.Source.Origin = cache.SourceStored
		},
		"same_batch":        func(d *report.Device) { d.Source.BatchID = old.Source.BatchID },
		"same_time":         func(d *report.Device) { d.Source.CapturedAt = old.Source.CapturedAt },
		"loose":             func(d *report.Device) { d.Source.Origin = "" },
		"reused":            func(d *report.Device) { d.Source.Origin = cache.SourceReused },
		"cached":            func(d *report.Device) { d.Source.Cached = true },
		"missing_proof":     func(d *report.Device) { d.Source.Identity = "" },
		"identity_unknown":  func(d *report.Device) { d.Source.Identity = cache.IdentityUnavailable },
		"identity_mismatch": func(d *report.Device) { d.Source.Identity = cache.IdentityMismatch },
		"unpinned":          func(d *report.Device) { d.Source.Origin = cache.SourceStored },
		"pinned": func(d *report.Device) {
			d.Source.Origin, d.Source.Identity, d.Source.Snapshot = cache.SourceStored, "", evidence.DigestString("snapshot")
		},
		"fallback":              func(d *report.Device) { d.Source.Origin = cache.SourceFallback },
		"failed_refresh":        func(d *report.Device) { d.Source.Attempt = &cache.Status{Failure: failure.CodeIncomplete} },
		"different_environment": func(d *report.Device) { d.Source.Environment = "other" },
		"changed_address":       func(d *report.Device) { d.Device.Mgmt = netip.MustParseAddr("192.0.2.99") },
		"different_view":        func(d *report.Device) { d.Device.Labels = map[string]string{"view": "other"} },
	}
	for name, update := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			now := old
			now.Source.BatchID = "current"
			now.Source.Snapshot = ""
			now.Source.CapturedAt = old.Source.CapturedAt.Add(time.Hour)
			now.Results = nil
			update(&now)
			if name == "verified" {
				for _, basis := range []report.TimeBasis{"", report.TimeBatch, report.TimeFile} {
					legacy := old
					legacy.Source.TimeBasis = basis
					rows := remediate.Recheck(legacy, now, model, checks, checks)
					if len(rows) != 1 || rows[0].State != "insufficient_evidence" || rows[0].Reason != "observation_time_unverified" {
						t.Fatalf("legacy %q: %+v", basis, rows)
					}
				}
			}
			rows := remediate.Recheck(old, now, model, checks, checks)
			want := "insufficient_evidence"
			if name == "verified" || name == "pinned" {
				want = "config_resolved"
			}
			if len(rows) != 1 || rows[0].State != want {
				t.Fatalf("%+v", rows)
			}
			row := rows[0]
			before, after := row.BeforeEvidence, row.AfterEvidence
			if before.TimeBasis != old.Source.TimeBasis || after.TimeBasis != report.ParseTimeBasis(string(now.Source.TimeBasis)) || row.ObjectKey == "" || before.Snapshot != old.Source.Snapshot || after.Snapshot != now.Source.Snapshot || before.CollectionID != "previous" || after.CollectionID != now.Source.BatchID || before.ObservedAt != old.Source.CapturedAt || after.ObservedAt != now.Source.CapturedAt || after.Identity != now.Source.Identity || after.Origin != now.Source.Origin || before.Environment != "lab" || after.Environment != now.Source.Environment || !before.PolicyDigest.Valid() || after.PolicyDigest != before.PolicyDigest {
				t.Fatalf("missing evidence: %+v", row)
			}
			reasons := map[string]string{"file_time": "observation_time_unverified", "batch_time": "observation_time_unverified", "missing_time_basis": "observation_time_unverified", "future": "future_evidence", "same_snapshot": "same_snapshot", "same_batch": "same_collection", "unbound_model": "source_model_mismatch", "same_time": "not_newer", "reused": "source_reused", "fallback": "source_fallback"}
			if reason, ok := reasons[name]; ok && row.Reason != reason {
				t.Errorf("reason: got %s, want %s", row.Reason, reason)
			}
		})
	}
}

func TestSiteEndpointsAndPartialVTYCannotReachRenderer(t *testing.T) {
	t.Parallel()
	rep, models := sample(t)
	for _, test := range []struct {
		id            assess.RuleID
		param, reason string
	}{
		{"ntp.servers", "servers", "site_target_unconfirmed"},
		{"ntp.servers", "endpoints", "site_target_unconfirmed"},
		{"line.vty_ssh_only", "", "incomplete_evidence"},
	} {
		d := rep.Devices[0]
		d.Rules = []assess.RuleOutcome{{Rule: test.id, State: assess.RuleRan, Findings: 1}}
		d.SiteParameters = map[assess.RuleID][]string{test.id: {test.param}}
		d.Coverage = d.Coverage.With(baseline.FacetLine, evidence.StatusPartial)
		d.Results = []report.Result{{Finding: assess.Finding{Rule: test.id, Subject: assess.NewSubject("device", d.Device.Label())}}}
		r := report.Report{Checks: []report.Check{{ID: test.id}}, Devices: []report.Device{d}}
		plan, err := remediate.Build(nil, r, models, func(remediate.RenderInput) remediate.RenderResult {
			t.Fatal("renderer received unapproved or incomplete finding")
			return remediate.RenderResult{}
		})
		if err != nil {
			t.Fatal(err)
		}
		if a := plan.Devices[0].Actions[0]; a.Status != remediate.Blocked || a.Reason != test.reason || len(plan.Waves) > 0 {
			t.Fatalf("unexpected action: %+v", a)
		}
	}
}

func TestAAACannotCloseWithUnusedListOrMissingKey(t *testing.T) {
	t.Parallel()
	rep, models := sample(t)
	d := rep.Devices[0]
	p := models[d.Device.ID]
	const id = "aaa.login_remote"
	sub := assess.NewSubject("device", d.Device.Label()).Child("aaa", "ops")
	d.Results = []report.Result{{Finding: assess.Finding{Rule: id, Subject: sub}}}
	d.Rules = []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}}
	checks := []report.Check{{ID: id}}
	now := d
	now.Source.CapturedAt = d.Source.CapturedAt.Add(time.Minute)
	now.Results = nil
	action := remediate.Action{Subject: sub.String(), Rules: []assess.RuleID{id}, Targets: map[assess.RuleID]remediate.Target{id: {ServerGroup: "auth"}}}
	p.AAA = baseline.AAA{
		Default: "ops",
		Sets:    []baseline.MethodSet{{Name: "ops", Login: baseline.MethodList{{Kind: baseline.MethodGroup, Group: "auth", Protocol: "tacacs"}, {Kind: baseline.MethodLocal}}}},
		Groups:  []baseline.ServerGroup{{Name: "auth", Protocol: "tacacs", Servers: []baseline.Server{{Host: "192.0.2.21", Keyed: true}}}},
	}
	if !action.Satisfied(now, p) {
		t.Fatal("active login chain was not recognized")
	}
	p.AAA.Default = "another"
	if rows := remediate.Recheck(d, now, p, checks, checks); len(rows) != 1 || rows[0].State != "insufficient_evidence" || action.Satisfied(now, p) {
		t.Fatalf("unused management list closed a deviation: %+v", rows)
	}
	p.AAA.Default = "ops"
	p.AAA.Groups[0].Servers[0].Keyed = false
	if action.Satisfied(now, p) {
		t.Fatal("missing remote key accepted")
	}
}

func TestBindingAndInterfaceClosureNeedsPositiveObjectEvidence(t *testing.T) {
	t.Parallel()
	rep, models := sample(t)
	old := rep.Devices[0]
	const domain, edge = "nac.domain", "iface.edge"
	checks := []report.Check{{ID: domain}, {ID: edge}}
	old.Rules = []assess.RuleOutcome{{Rule: domain, State: assess.RuleRan}, {Rule: edge, State: assess.RuleRan}}
	root := assess.NewSubject("device", old.Device.Label())
	bad := func(name string, bindings ...string) report.Result {
		f := assess.Finding{Rule: domain, Subject: root.Child("nac-domain", name)}
		for _, b := range bindings {
			f.Fields = append(f.Fields, evidence.Field{Key: "binding", Value: b})
		}
		return report.Result{Finding: f}
	}
	const a, b = "dot1x GE1/0/1", "dot1x GE1/0/2"
	old.Results = []report.Result{bad("wrong", a, b), {Finding: assess.Finding{Rule: edge, Subject: root.Child("ports", "edge"), Fields: []evidence.Field{
		{Key: "interface", Value: "GE1/0/1"}, {Key: "interface", Value: "GE1/0/2"}, {Key: "interface", Value: "GE1/0/3"},
	}}}}
	now := old
	now.Source.CapturedAt = old.Source.CapturedAt.Add(time.Hour)
	now.Results = []report.Result{bad("still-wrong", b)}
	now.Objects = map[assess.RuleID][]report.Object{
		domain: {{Subject: report.ObjectKey("binding", a), Status: report.StatusPass}, {Subject: report.ObjectKey("binding", b), Status: report.StatusFail}},
		edge:   {{Subject: report.ObjectKey("interface", "GE1/0/1"), Status: report.StatusNotApplicable}, {Subject: report.ObjectKey("interface", "GE1/0/3"), Status: report.StatusPass}},
	}
	rows := remediate.Recheck(old, now, models[old.Device.ID], checks, checks)
	want := []string{"config_resolved", "still_open", "not_applicable", "object_missing", "config_resolved"}
	if len(rows) != len(want) || rows[0].Binding != a || rows[1].Binding != b {
		t.Fatalf("unexpected object grouping: %+v", rows)
	}
	for i, state := range want {
		if rows[i].State != state {
			t.Errorf("row %d want %s got %+v", i, state, rows[i])
		}
	}
	now.Objects[edge] = nil
	rows = remediate.Recheck(old, now, models[old.Device.ID], checks, checks)
	if rows[2].State != "object_missing" {
		t.Errorf("empty scope: %+v", rows)
	}
	delete(now.Objects, edge)
	rows = remediate.Recheck(old, now, models[old.Device.ID], checks, checks)
	if rows[2].State != "insufficient_evidence" {
		t.Errorf("unrecorded scope: %+v", rows)
	}
}

func TestPlanRejectsStaleSource(t *testing.T) {
	t.Parallel()
	r, models := sample(t)
	r.Devices[0].Source.Stale = true
	plan, err := remediate.Build(nil, r, models, func(remediate.RenderInput) remediate.RenderResult {
		t.Fatal("stale evidence reached the renderer")
		return remediate.RenderResult{}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Waves) > 0 || len(plan.Devices) == 0 || plan.Devices[0].Actions[0].Reason != "backup_unavailable" {
		t.Fatalf("stale source accepted: %+v", plan.Devices)
	}
}

func TestHardEvidenceConflictsPrecedeOpenAndWaiver(t *testing.T) {
	t.Parallel()
	rep, models := sample(t)
	old := rep.Devices[0]
	old.Source.Snapshot = evidence.DigestString("same")
	old.Source.BatchID = "same"
	model := models[old.Device.ID]
	checks := rep.Checks[:1]
	for reason, f := range map[string]func(*report.Device){
		"future_evidence":       func(d *report.Device) { d.Source.CapturedAt = time.Now().Add(time.Hour) },
		"identity_unverified":   func(d *report.Device) { d.Source.Identity = cache.IdentityMismatch },
		"source_model_mismatch": func(d *report.Device) { d.Source.Digest = evidence.DigestString("other") },
	} {
		for _, waiver := range []*report.Waiver{nil, {ID: "exempt"}} {
			now := old
			now.Results = slices.Clone(old.Results)
			now.Results[0].Waiver = waiver
			f(&now)
			if reason == "future_evidence" {
				before := old
				before.Source.CapturedAt, now.Source.CapturedAt = now.Source.CapturedAt, old.Source.CapturedAt
				rows := remediate.Recheck(before, now, model, checks, checks)
				if len(rows) != 1 || rows[0].State != "insufficient_evidence" || rows[0].Reason != reason {
					t.Fatalf("future old source waiver=%v: %+v", waiver, rows)
				}
				now.Source.CapturedAt = before.Source.CapturedAt
			}
			rows := remediate.Recheck(old, now, model, checks, checks)
			if len(rows) != 1 || rows[0].State != "insufficient_evidence" || rows[0].Reason != reason {
				t.Errorf("%s waiver=%v: %+v", reason, waiver, rows)
			}
		}
	}
}

func BenchmarkRecheckDuplicateFindings(b *testing.B) {
	rep, models := sample(b)
	d := rep.Devices[0]
	d.Results = slices.Repeat(d.Results, 512)
	p := models[d.Device.ID]
	b.ReportAllocs()
	for b.Loop() {
		rows, err := remediate.RecheckContext(b.Context(), d, d, p, rep.Checks, rep.Checks)
		if err != nil || len(rows) != 2 || rows[0].OpenCount != 512 {
			b.Fatalf("%v %v", rows, err)
		}
	}
}
