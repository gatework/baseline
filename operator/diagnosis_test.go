package operator

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/vendors"
)

type observationSource struct {
	text string
	sec  int64
}

func (s observationSource) Scan(context.Context) (workflow.Scan, error) {
	d := device.Device{ID: "sw", Name: "sw", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "cisco_ios", Vendor: "ios"}
	src := report.Source{TimeBasis: report.TimeObservation,
		Status: backup.StatusAvailable, Origin: cache.SourceStored, Environment: "lab",
		Snapshot: evidence.DigestString(s.text), Digest: evidence.DigestString(s.text), CapturedAt: time.Unix(s.sec, 0),
	}
	target := workflow.Target{Device: d, Source: src, Read: func(context.Context) (string, report.Source, error) { return s.text, src, nil }}
	return workflow.Scan{Targets: []workflow.Target{target}}, nil
}

// Use the same policy and device across snapshots, varying only the synthetic configuration.
func inspectIOS(t *testing.T, text string, sec int64, ids ...assess.RuleID) (report.Report, *baseline.Posture) {
	t.Helper()
	pol, err := policy.Decode([]byte(`layers:
 - name: site
   checks:
     ntp.servers: {params: {servers: [192.0.2.1, 192.0.2.2], order: strict, min: 1, exclusive: true}}`))
	if err != nil {
		t.Fatal(err)
	}
	cat, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	r, err := workflow.New(observationSource{"hostname sw\n" + text, sec}, vendors.New(nil), pol, cat, workflow.Options{
		SensitiveParam: check.SensitiveParam, ValidateParams: check.ValidateParams, WiredAccess: check.WiredAccess,
	})
	if err != nil {
		t.Fatal(err)
	}
	sel, err := r.Select(t.Context(), device.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	rep, p, err := r.ReviewInputs(t.Context(), sel, ids)
	if err != nil {
		t.Fatal(err)
	}
	rep.Environment, rep.PolicyBasis = "lab", "formal"
	return rep, p["sw"]
}

func TestAtomicRecheckListEvidence(t *testing.T) {
	t.Parallel()
	const first = "ntp server 192.0.2.1\n"
	const second = "ntp server 192.0.2.2\n"
	const extra = "ntp server 192.0.2.3\n"
	const alternate = "ntp server 192.0.2.4\n"
	for _, tc := range []struct{ name, old, now, state string }{
		{"order unobserved", second + first, second, "insufficient_evidence"},
		{"order repaired", second + first, first + second, "config_resolved"},
		{"order verified with extra", second + first, first + second + extra, "config_resolved"},
		{"missing endpoint restored", second, first + second + extra, "config_resolved"},
		{"unexpected removed", first + second + extra, first + second, "config_resolved"},
		{"entire list removed", first + second + extra, "", "insufficient_evidence"},
		{"unexpected fixed independently", first + second + extra, second, "config_resolved"},
		{"unexpected replaced", first + second + extra, first + second + alternate, "still_open"},
		{"unexpected count changed", first + second + extra + alternate, first + second + alternate, "still_open"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			old, _ := inspectIOS(t, tc.old, 10, "ntp.servers")
			now, p := inspectIOS(t, tc.now, 20, "ntp.servers")
			r := assessmentRun{saved: old, current: old}
			r.Environment, r.Device = "lab", deviceKey(old.Devices[0].Device)
			before, err := r.project(t.Context(), "findings")
			if err != nil || len(before.risks) != 1 {
				t.Fatal(before, err)
			}
			r.current, r.posture, r.Finding = now, p, before.risks[0].Finding
			rows, err := r.recheck(t.Context())
			if err != nil || len(rows) != 1 || rows[0].State != tc.state || rows[0].Finding != r.Finding {
				t.Fatalf("want %s for same finding, got %+v, %v", tc.state, rows, err)
			}
			if tc.state == "still_open" {
				v, err := r.project(t.Context(), "diagnose")
				if err != nil || len(v.detail) != 1 || v.detail[0].Risk.Code != "unexpected_endpoint" {
					t.Fatal(v, err)
				}
			}
		})
	}
}

func TestAtomicCommunityStability(t *testing.T) {
	t.Parallel()
	const text = "snmp-server community public RW\nsnmp-server community private RW\n"
	for _, id := range []assess.RuleID{"snmp.default_community", "snmp.community_acl", "snmp.write_community"} {
		t.Run(string(id), func(t *testing.T) {
			t.Parallel()
			old, _ := inspectIOS(t, text, 10, id)
			now, p := inspectIOS(t, "!\n"+text, 20, id)
			r := assessmentRun{saved: old, current: old}
			r.Environment, r.Device = "lab", deviceKey(old.Devices[0].Device)
			v, err := r.project(t.Context(), "findings")
			if err != nil || len(v.risks) != 1 || v.Open != 1 {
				t.Fatal(v, err)
			}
			r.current, r.posture, r.Finding = now, p, v.risks[0].Finding
			next, err := r.project(t.Context(), "diagnose")
			if err != nil || len(next.detail) != 1 {
				t.Fatal(next, err)
			}
			x := next.detail[0]
			if x.Risk.Object != v.risks[0].Object || x.ObjectKind != "snmp-community" || !slices.Equal(x.Lines, []int{3, 4}) {
				t.Fatalf("wrong identity or evidence %+v", x)
			}
			rows, err := r.recheck(t.Context())
			if err != nil || len(rows) != 1 || rows[0].State != "still_open" {
				t.Fatal(rows, err)
			}
			r.current, r.posture = inspectIOS(t, "!\n", 30, id)
			rows, err = r.recheck(t.Context())
			if err != nil || len(rows) != 1 || rows[0].State == "config_resolved" {
				t.Fatal("removed declarations cannot prove repair", rows, err)
			}
		})
	}
}

func TestAtomicPortDiagnosisAndTiedRanking(t *testing.T) {
	t.Parallel()
	const text = "ntp server 192.0.2.1\nlogging host 192.0.2.2\ninterface GigabitEthernet1/0/1\n switchport mode access\ninterface GigabitEthernet1/0/2\n switchport mode access\n"
	rep, p := inspectIOS(t, text, 10, "clock.timezone", "logging.source", "ntp.source", "iface.edge")
	r := assessmentRun{current: rep, posture: p}
	r.Environment, r.Device = "lab", deviceKey(rep.Devices[0].Device)
	v, err := r.project(t.Context(), "findings")
	if err != nil || len(v.risks) != 5 {
		t.Fatal(v, err)
	}
	var lines []int
	var rules []string
	for _, row := range v.risks {
		rules = append(rules, row.Rule)
		r.Finding = row.Finding
		view, err := r.project(t.Context(), "diagnose")
		if err != nil || len(view.detail) != 1 {
			t.Fatal(view, err)
		}
		x := view.detail[0]
		if x.Fact == nil || x.ObjectKind == "other" {
			t.Errorf("missing fact or kind %+v", x)
		}
		b, err := json.Marshal(x)
		if err != nil || strings.Contains(string(b), "GigabitEthernet") || strings.Contains(string(b), "192.0.2.") {
			t.Fatal("invalid or sensitive diagnosis", err)
		}
		if row.Rule == "iface.edge" {
			if !slices.Equal(x.Lines, []int{row.Line}) || x.ObjectKind != "interface" {
				t.Errorf("cross-port evidence %+v", x)
			}
			lines = append(lines, row.Line)
		}
	}
	slices.Sort(lines)
	if !slices.Equal(lines, []int{4, 6}) || !slices.IsSorted(rules) {
		t.Errorf("lines=%v rules=%v", lines, rules)
	}
}

func TestAtomicFactsCoverCatalogWithoutFreeText(t *testing.T) {
	t.Parallel()
	const marker = "unreviewed-private-value"
	for _, rule := range check.Rules() {
		id := rule.Meta().ID
		f := assess.Finding{Rule: id, Actual: marker, Expected: marker, Detail: marker, Subject: assess.NewSubject("device", marker)}
		switch id {
		case "clock.timezone":
			f.Actual, f.Expected = "", "+08:00"
		case "nac.dot1x":
			f.Expected = "required"
			f.Fields = []evidence.Field{{Key: "reason", Value: "global_disabled"}}
		}
		f.Fields = append(f.Fields,
			evidence.Field{Key: "reason", Value: marker},
			evidence.Field{Key: "problem", Value: "too_few"},
			evidence.Field{Key: "observed_count", Value: marker},
			evidence.Field{Key: "deviation", Value: "local_fallback"},
		)
		fact := issues.Measurement(f)
		if fact == nil || fact.Property == "" || fact.Expected == "" || fact.Observed == "" ||
			strings.Contains(fact.Property+fact.Observed+fact.Expected, marker) {
			t.Errorf("%s has an incomplete or unsafe fact", id)
		}
	}
}

func TestAtomicFactMeasurements(t *testing.T) {
	t.Parallel()
	const config = "line vty 0 4\n exec-timeout 20 0\n transport input ssh\n"
	rep, _ := inspectIOS(t, config, 10, "line.idle_timeout", "ntp.servers", "ntp.source", "clock.timezone")
	want := map[assess.RuleID]issues.Fact{
		"line.idle_timeout": {Property: "max_idle_seconds", Expected: "900", Observed: "1200"},
		"ntp.servers":       {Property: "minimum_endpoints", Expected: "1", Observed: "0"},
		"ntp.source":        {Property: "source_interface", Expected: "configured_as_required", Observed: "missing"},
		"clock.timezone":    {Property: "utc_offset", Expected: "+08:00", Observed: "missing"},
	}
	for _, res := range rep.Devices[0].Results {
		f := res.Finding
		if f.Rule == "ntp.servers" && !slices.Contains(f.Fields, evidence.Field{Key: "problem", Value: "too_few"}) {
			continue
		}
		x := issues.Measurement(f)
		if x == nil || *x != want[f.Rule] {
			t.Errorf("%s: got %+v want %+v", f.Rule, x, want[f.Rule])
		}
		delete(want, f.Rule)
	}
	if len(want) > 0 {
		t.Errorf("missing measurements: %v", want)
	}
}

func TestAtomicGroupPrefersOpenEvidence(t *testing.T) {
	t.Parallel()
	const text = "snmp-server community public RW\nsnmp-server community private RW\n"
	rep, _ := inspectIOS(t, text, 10, "snmp.write_community")
	d := &rep.Devices[0]
	for i := range d.Results {
		d.Results[i].Waiver = &report.Waiver{ID: "lab"}
		r := assessmentRun{current: rep, Environment: "lab"}
		v, err := r.project(t.Context(), "diagnose")
		if err != nil || len(v.detail) != 1 || v.Open != 1 || v.Waived != 0 {
			t.Fatalf("waiver %d: expected one open issue, got %+v, %v", i, v, err)
		}
		detail := v.detail[0]
		if detail.Fact == nil || detail.Fact.Observed != "1" || !slices.Equal(detail.Lines, []int{3 - i}) {
			t.Fatalf("waiver %d: expected only open evidence, got %+v", i, detail)
		}
		d.Results[i].Waiver = nil
	}
}

func TestAtomicDiagnosisObjectKinds(t *testing.T) {
	t.Parallel()
	for key, kind := range map[string]string{
		"device": "device", "aaa:default/deviation:local_fallback": "aaa", "line:vty 0 4/function:command": "line",
		"aaa-group:lab/protocol:radius/function:authentication":                                 "aaa-group",
		"aaa-group:lab/aaa:default/function:authentication/server:192.0.2.1/vrf:test/port:1812": "server",
		"ntp:source/peer:192.0.2.1/vrf:lab":                                                     "peer", "ntp:auth/slot:primary": "slot",
		"snmp:communities": "snmp-community", "snmp-trap:servers": "snmp-trap",
		"unreviewed:arbitrary": "other",
	} {
		if got := issues.ObjectKind(key); got != kind {
			t.Errorf("kind of %q: got %q want %q", key, got, kind)
		}
	}
}
