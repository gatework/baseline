package workflow_test

import (
	"context"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
)

type objectVendor struct {
	fakeExtractor
	corrected bool
}

func (v objectVendor) For(device.Device, string) (baseline.Extractor, bool) { return v, true }

func (objectVendor) Facets() []evidence.Dimension {
	return []evidence.Dimension{baseline.FacetInterface, baseline.FacetNAC, baseline.FacetTelnet}
}

func (v objectVendor) Extract(_ context.Context, d device.Device, doc *config.Document) (baseline.Extraction, error) {
	p := &baseline.Posture{Device: d, Config: doc}
	p.Interfaces = []baseline.Interface{
		{Name: "GE1/0/1", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Edge: v.corrected},
		{Name: "GE1/0/2", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Description: "spare"},
		{Name: "GE1/0/3", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Shutdown: v.corrected},
	}
	p.NAC.Bindings = []baseline.NACDomain{
		{Method: "dot1x", Binding: "GE1/0/1", Domain: "wrong", Line: 1},
		{Method: "dot1x", Binding: "GE1/0/2", Domain: "wrong", Line: 1},
	}
	p.Services.Telnet.State = baseline.StateEnabled
	if v.corrected {
		p.NAC.Bindings[0].Domain = "staff"
		p.NAC.Bindings[1].Domain = "another"
		p.Services.Telnet.State = baseline.StateDisabled
	}
	return baseline.NewTally(d.ID, v.Vendor(), v.Facets()...).Result(p), nil
}

func objectReport(t *testing.T, corrected bool, domain string) report.Report {
	t.Helper()
	cat, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Decode([]byte(`
layers:
  - name: site
    checks:
      iface.edge: {params: {exempt_descriptions: [spare]}}
      nac.domain: {params: {domain: '` + domain + `'}}
`))
	if err != nil {
		t.Fatal(err)
	}
	r, err := workflow.New(fakeSource{"sw": "sysname sw"}, objectVendor{corrected: corrected}, pol, cat, workflow.Options{SensitiveParam: check.SensitiveParam})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.CheckRules(t.Context(), device.Selector{}, []assess.RuleID{"iface.edge", "nac.domain", "service.telnet"}, batch.Events[report.Device]{})
	if err != nil {
		t.Fatal(err)
	}
	src := &rep.Devices[0].Source
	src.TimeBasis, src.Origin, src.Identity, src.CapturedAt = report.TimeObservation, cache.SourceCollected, cache.IdentityMatched, time.Unix(100, 0)
	if corrected {
		src.CapturedAt = src.CapturedAt.Add(time.Hour)
	}
	return rep
}

func TestObjectScopeSurvivesAggregation(t *testing.T) {
	t.Parallel()
	before, err := objectReport(t, false, "staff").Outcomes("before")
	if err != nil {
		t.Fatal(err)
	}
	after, err := objectReport(t, true, "staff").Outcomes("after")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		report.ObjectKey("interface", "GE1/0/1"):     "resolved",
		report.ObjectKey("interface", "GE1/0/2"):     "incomparable",
		report.ObjectKey("interface", "GE1/0/3"):     "incomparable",
		report.ObjectKey("binding", "dot1x GE1/0/1"): "resolved",
		report.ObjectKey("binding", "dot1x GE1/0/2"): "persistent",
		report.ObjectKey("service", "telnet"):        "resolved",
	}
	for _, change := range assess.Compare(before, after) {
		if change.Before == nil || change.After == nil || change.State != want[change.Before.Subject] {
			t.Fatalf("wrong transition: %+v, prior=%+v next=%+v", change, change.Before, change.After)
		}
		delete(want, change.Before.Subject)
	}
	if len(want) > 0 {
		t.Fatalf("missing object outcomes: %v", want)
	}
	d := objectReport(t, false, "").Devices[0]
	if d.Status("nac.domain") != report.StatusNotApplicable || d.Objects["nac.domain"][0].Reason != "no_expectation" {
		t.Fatalf("empty expectation accepted: %+v", d.Objects)
	}
}

// Rules often visit the same interface in the same order but disagree
// about its status. Reusing the lookup index must not share their rows.
func TestInterfaceScopesStayIndependent(t *testing.T) {
	t.Parallel()
	const port = "GE1/0/1"
	src := &topologySource{rows: []*topologyDevice{{
		name: "LAB-SW01", role: baseline.WiredSwitch,
		ports: []baseline.Interface{
			{Name: port, Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, AccessVLAN: 10, Line: 4},
			{Name: "GE1/0/2", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Line: 5},
			{Name: "GE1/0/2", Kind: baseline.InterfacePhysical, Mode: baseline.PortAccess, Line: 6},
		},
	}}}
	catalog, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Decode([]byte("layers: [{name: default}]"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := workflow.New(src, src, pol, catalog, workflow.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ids := []assess.RuleID{"iface.edge", "iface.vlan1", "iface.description"}
	rep, err := r.CheckRules(t.Context(), device.Selector{}, ids, batch.Events[report.Device]{})
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[assess.RuleID]report.Status{
		"iface.edge":        report.StatusFail,
		"iface.vlan1":       report.StatusPass,
		"iface.description": report.StatusNotApplicable,
	} {
		got := rep.Devices[0].Objects[id]
		if len(got) != 2 || got[0].Subject != report.ObjectKey("interface", port) || got[0].Status != want {
			t.Fatalf("%s: wanted %s for %s, got %+v", id, want, port, got)
		}
		if got[1].Status != report.StatusIncomplete || got[1].Reason != "duplicate_object" || got[1].Line != 5 {
			t.Fatalf("%s: lost duplicate object evidence: %+v", id, got[1])
		}
	}
}
