package remediate_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

func TestRecheckRequiresNewVerifiedEvidenceForClosure(t *testing.T) {
	t.Parallel()
	rep, models := sample(t)
	old := rep.Devices[0]
	old.Source.Environment = "lab"
	model := models[old.Device.ID]
	model.SNMP.State = baseline.StateEnabled
	const id = "snmp.trap_hosts"
	checks := []report.Check{{ID: id, Requires: []evidence.Dimension{baseline.FacetSNMP}}}
	old.Rules = []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}}
	old.Results = []report.Result{{Finding: assess.Finding{Rule: id, Subject: assess.NewSubject("device", old.Device.Label()).Child("snmp-trap", "servers")}}}
	tests := map[string]func(*report.Device){
		"verified":              func(*report.Device) {},
		"unbound_model":         func(d *report.Device) { d.Source.Digest = evidence.DigestString("other configuration") },
		"missing_time":          func(d *report.Device) { d.Source.CapturedAt = time.Time{} },
		"same_time":             func(d *report.Device) { d.Source.CapturedAt = old.Source.CapturedAt },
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
			now.Source.CapturedAt = old.Source.CapturedAt.Add(time.Hour)
			now.Results = nil
			update(&now)
			rows := remediate.Recheck(old, now, model, checks, checks)
			want := "insufficient_evidence"
			if name == "verified" {
				want = "config_resolved"
			}
			if len(rows) != 1 || rows[0].State != want {
				t.Fatalf("%+v", rows)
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
