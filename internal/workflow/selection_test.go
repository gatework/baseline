package workflow_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/vendors"
)

func TestSelectChecks(t *testing.T) {
	t.Parallel()
	metas := []assess.Meta{
		{ID: "snmp.v3_only"}, {ID: "ntp.servers"}, {ID: "snmp.community_acl"},
		{ID: "text.comware.stp"}, {ID: "text.comware.custom"}, {ID: "text.nxos.banner"},
	}
	tests := []struct {
		name   string
		topics []string
		checks []string
		want   []assess.RuleID
		err    error
	}{
		{name: "all", want: []assess.RuleID{"snmp.v3_only", "ntp.servers", "snmp.community_acl",
			"text.comware.stp", "text.comware.custom", "text.nxos.banner"}},
		{name: "several topics", topics: []string{" NTP ", "SNMP"}, want: []assess.RuleID{"snmp.v3_only", "ntp.servers", "snmp.community_acl"}},
		{name: "vendor and custom text", topics: []string{"text.comware"}, want: []assess.RuleID{"text.comware.stp", "text.comware.custom"}},
		{name: "exact ids in catalog order", checks: []string{"ntp.servers", "snmp.v3_only", "ntp.servers"},
			want: []assess.RuleID{"snmp.v3_only", "ntp.servers"}},
		{name: "intersection", topics: []string{"snmp"}, checks: []string{"ntp.servers", "snmp.community_acl"},
			want: []assess.RuleID{"snmp.community_acl"}},
		{name: "empty intersection", topics: []string{"snmp"}, checks: []string{"ntp.servers"}, err: workflow.ErrNoChecks},
		{name: "unknown topic", topics: []string{"snmp", "smp"}, err: workflow.ErrUnknownTopic},
		{name: "unknown check", topics: []string{"ntp"}, checks: []string{"snmp.unknown"}, err: workflow.ErrUnknownCheck},
		{name: "glob is not exact", checks: []string{"snmp.*"}, err: workflow.ErrUnknownCheck},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := workflow.SelectChecks(metas, tc.topics, tc.checks)
			if !errors.Is(err, tc.err) || !slices.Equal(got, tc.want) {
				t.Errorf("got %v, %v; want %v, %v", got, err, tc.want, tc.err)
			}
		})
	}
}

// A frozen selection must be reusable with different rule filters without scanning again.
type configOnlySource struct {
	fakeSource
	device device.Device
	scans  atomic.Int32
}

func (src *configOnlySource) Scan(ctx context.Context) (workflow.Scan, error) {
	if src.scans.Add(1) != 1 {
		return workflow.Scan{}, errors.New("unexpected second device listing")
	}
	scan, err := src.fakeSource.Scan(ctx)
	for i := range scan.Targets {
		scan.Targets[i].Device = src.device
	}
	return scan, err
}

func TestRunnerCheckSelection(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	probe := assess.Check(assess.Meta{ID: "test.probe", Title: "test", Category: assess.CategoryConfiguration,
		Severity: assess.SeverityLow}, func(check.Input) []assess.Finding {
		calls.Add(1)
		return nil
	})
	catalog, err := check.New(probe)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Decode([]byte(`
layers:
  - name: branch
    scope: [site=lab]
    disable: [service.http]
    checks:
      service.telnet: {severity: low}
      ntp.servers: {params: {min: 4}}
waivers:
  - {id: W, checks: [service.telnet], subject: "*/service:telnet", owner: ops, reason: lab, expires: 2099-01-01}
`))
	if err != nil {
		t.Fatal(err)
	}
	r, err := workflow.New(&configOnlySource{fakeSource: fakeSource{"sw": "telnet server enable"},
		device: device.Device{ID: "sw", Name: "sw", Site: "lab", Mgmt: netip.MustParseAddr("192.0.2.1")}}, fakeVendors{}, pol, catalog, workflow.Options{})
	if err != nil {
		t.Fatal(err)
	}
	selection, err := r.Select(t.Context(), device.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	ids := []assess.RuleID{"line.vty_aaa", "service.telnet", "service.http"}
	events := batch.Events[report.Device]{}
	rep, err := r.CheckSelection(t.Context(), selection, ids, events)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Devices) != 1 || len(rep.Checks) != len(ids) || calls.Load() != 0 {
		t.Fatalf("devices %d, declarations %d, unselected calls %d", len(rep.Devices), len(rep.Checks), calls.Load())
	}
	d := rep.Devices[0]
	if len(d.Rules) != len(ids) || len(d.Results) != 1 || !slices.Equal(d.Layers, []string{"branch"}) {
		t.Fatalf("scoped device %+v", d)
	}
	if _, unselected := d.Policy["ntp.servers"]; unselected {
		t.Fatal("report contains policy from an unselected check")
	}
	for i, id := range ids {
		if rep.Checks[i].ID != id || d.Rules[i].Rule != id {
			t.Errorf("report declarations and rules should retain catalog order for %s", id)
		}
	}
	if d.Status("line.vty_aaa") != report.StatusUnsupported || d.Status("service.http") != report.StatusDisabled ||
		d.Status("service.telnet") != report.StatusWaived || d.Results[0].Finding.Severity != assess.SeverityLow ||
		d.Results[0].Waiver.ID != "W" {
		t.Fatalf("policy and evidence in scoped device %+v", d)
	}
	if _, err := r.CheckRules(t.Context(), device.Selector{}, []assess.RuleID{"missing.rule"}, events); !errors.Is(err, workflow.ErrUnknownCheck) {
		t.Errorf("expected unknown check before device listing, got %v", err)
	}
	one, err := selection.ForDevice(d.Device)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := selection.ForDevice(device.Device{ID: "another"}); !errors.Is(err, workflow.ErrNoTargets) {
		t.Fatalf("unselected device: %v", err)
	}
	if _, err := r.CheckSelection(t.Context(), one, nil, events); err != nil || calls.Load() != 1 {
		t.Errorf("full run after scoped run: calls %d, error %v", calls.Load(), err)
	}
	// A visitor failure must survive batch cancellation and release the frozen selection.
	stop := errors.New("stop review")
	err = r.ReviewEach(t.Context(), one, ids, func(row report.Device, model *baseline.Posture, checks []report.Check) error {
		if row.Device.ID != d.Device.ID || model == nil || len(checks) != len(ids) {
			t.Error("streamed review did not receive its selected device and checks")
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("visitor error: %v", err)
	}

}

func TestRunnerScopedCommunityWaiver(t *testing.T) {
	t.Parallel()
	pol, err := policy.Decode([]byte(`
layers:
  - name: lab
    checks: {snmp.default_community: {severity: medium, params: {forbidden: [fixture-alpha, fixture-beta, lab-fixture, fixture-open, 'fixture-x/snmp-community-ref:line-2']}}}
waivers:
  - {id: W-old, checks: [snmp.default_community], subject: "*/snmp-community:fixture-alpha", owner: lab, reason: sample, expires: 2099-01-01}
  - {id: W-new, checks: [snmp.default_community], subject: "*/snmp-community-ref:line-2", owner: lab, reason: sample, expires: 2099-01-01}
  - {id: W-later, checks: [snmp.default_community], subject: "*/snmp-community:fixture-beta", owner: lab, reason: sample, expires: 2099-01-01}
  - {id: W-glob, checks: [snmp.default_community], subject: "*/snmp-community:l*", owner: lab, reason: sample, expires: 2099-01-01}
  - {id: W-other, checks: [snmp.default_community], subject: "*line*", owner: lab, reason: sample, expires: 2099-01-01}
text_rules:
  - dialect: comware
    rules:
      - id: notifications
        title: Check notification configuration
        require: ['^snmp-agent community read fixture-missing$']
        forbid: ['^snmp-agent target-host ']
`))
	if err != nil {
		t.Fatal(err)
	}
	cat, err := bootstrap.Catalog(pol)
	if err != nil {
		t.Fatal(err)
	}
	src := &configOnlySource{device: device.Device{ID: "sw", Vendor: "h3c", Mgmt: netip.MustParseAddr("192.0.2.1")}, fakeSource: fakeSource{"sw": "snmp-agent community read FIXTURE-ALPHA\nsnmp-agent community read fixture-beta\n" +
		"snmp-agent community read lab-fixture\nsnmp-agent community read fixture-open\n" +
		"snmp-agent community read fixture-x/snmp-community-ref:line-2\n" +
		"snmp-agent target-host trap address udp-domain 192.0.2.2 params securityname fixture-trap v2c\n"}}
	r, err := workflow.New(src, vendors.New(nil), pol, cat, workflow.Options{})
	if err != nil {
		t.Fatal(err)
	}
	selection, err := r.Select(t.Context(), device.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	ids := []assess.RuleID{"snmp.default_community", "text.comware.notifications"}
	rep, err := r.CheckSelection(t.Context(), selection, ids, batch.Events[report.Device]{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Devices) != 1 || len(rep.Devices[0].Results) != 7 {
		t.Fatal("expected five community findings and two custom text findings")
	}
	var waived []string
	for _, result := range rep.Devices[0].Results {
		if result.Waiver != nil {
			waived = append(waived, result.Waiver.ID+" "+result.Finding.Subject.Key())
		}
	}
	if !slices.Equal(waived, []string{"W-old line-1", "W-new line-2", "W-glob line-3", "W-other line-5"}) ||
		rep.Highest() != assess.SeverityMedium {
		t.Fatalf("unexpected subject-scoped waivers or severity: %v, %v", waived, rep.Highest())
	}
	body, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(string(body))
	if strings.Contains(text, "fixture-") || strings.Contains(text, "lab-fixture") {
		t.Fatal("custom community name leaked into report")
	}
}

func TestScopedRuleValidatesUnselectedPolicyParameters(t *testing.T) {
	t.Parallel()
	pol, err := policy.Decode([]byte("layers: [{name: bad, checks: {ntp.servers: {params: {min: not-an-integer}}}}]"))
	if err != nil {
		t.Fatal(err)
	}
	cat, _ := check.New()
	r, err := workflow.New(fakeSource{"sw": ""}, fakeVendors{}, pol, cat, workflow.Options{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.CheckRules(t.Context(), device.Selector{}, []assess.RuleID{"service.ssh"}, batch.Events[report.Device]{})
	if !errors.Is(err, policy.ErrInvalid) {
		t.Fatalf("expected a policy validation error before reading: %v", err)
	}
	if len(rep.Devices) != 1 || rep.Devices[0].Error != workflow.CodePolicy {
		t.Fatal("scoping bypassed policy parameter validation")
	}
}

func TestExpiredWaiversFollowCheckScope(t *testing.T) {
	t.Parallel()
	pol, err := policy.Decode([]byte(`
layers: []
waivers:
  - {id: old-snmp, checks: ["snmp.*"], owner: lab, reason: sample, expires: 2000-01-01}
  - {id: old-exact, checks: [service.telnet], owner: lab, reason: sample, expires: 2000-01-01}
  - {id: old-overlap, checks: [ntp.servers, "service.*"], owner: lab, reason: sample, expires: 2000-01-01}
`))
	if err != nil {
		t.Fatal(err)
	}
	cat, _ := check.New()
	r, err := workflow.New(fakeSource{"sw": ""}, fakeVendors{}, pol, cat, workflow.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ids  []assess.RuleID
		want []string
	}{
		{[]assess.RuleID{"service.telnet"}, []string{"old-exact", "old-overlap"}},
		{[]assess.RuleID{"ntp.auth"}, nil},
		{nil, []string{"old-snmp", "old-exact", "old-overlap"}},
	} {
		rep, err := r.CheckRules(t.Context(), device.Selector{}, tc.ids, batch.Events[report.Device]{})
		if err != nil {
			t.Fatal(err)
		}
		if got := rep.Devices[0].ExpiredWaivers; !slices.Equal(got, tc.want) {
			t.Errorf("%v: expired %v, want %v", tc.ids, got, tc.want)
		}
	}
}
