package survey_test

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/survey"
)

func sample(name, region, site string, ntp []string, domain string) survey.Sample {
	p := &baseline.Posture{}
	for _, h := range ntp {
		p.Time.NTP = append(p.Time.NTP, baseline.Server{Host: h, Rank: baseline.RankOrdered})
	}
	if domain != "" {
		p.NAC = baseline.NAC{Dot1x: true, Bindings: []baseline.NACDomain{{Domain: domain}}}
	}
	var coverage evidence.Coverage
	for _, facet := range baseline.Facets() {
		coverage = coverage.With(facet, evidence.StatusComplete)
	}
	return survey.Sample{Device: device.Device{ID: name, Name: name, Site: site, Labels: map[string]string{"region": region}},
		Posture: p, Coverage: coverage, RecommendationEligible: true}
}

func fleet() []survey.Sample {
	std := []string{"192.0.2.18", "192.0.2.19"}
	return []survey.Sample{
		sample("TST2-SW01", "tst", "TST2", std, "tst"),
		sample("TST2-SW02", "tst", "TST2", std, "tst"),
		sample("TST2-SW03", "tst", "TST2", []string{"192.0.2.19", "192.0.2.18"}, "tst"),
		sample("LAB3-SW01", "lab", "LAB3", std, "lab"),
		sample("LAB3-SW02", "lab", "LAB3", std, "lab"),
		sample("DEV9-SW01", "dev", "DEV9", []string{"198.51.100.1"}, ""),
		sample("DEV9-SW02", "dev", "DEV9", []string{"198.51.100.1"}, ""),
	}
}

func build(t *testing.T, samples []survey.Sample, quorum float64) survey.Survey {
	t.Helper()
	// The original regional fixtures deliberately include single-device sites.
	s, err := (survey.Options{MinSamples: 1}).Build(samples, quorum)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBuild(t *testing.T) {
	t.Parallel()
	s := build(t, fleet(), 0.5)
	g, ok := s.Lookup("ntp.servers", "global")
	if !ok || !g.Reached || g.Consensus != "192.0.2.18 > 192.0.2.19" || g.Values[0].Count != 4 {
		t.Fatalf("global ntp %+v", g)
	}
	tst, _ := s.Lookup("ntp.servers", "region=tst")
	if !tst.Reached || len(tst.Values) != 2 {
		t.Errorf("order is part of the value: %+v", tst)
	}
	d, _ := s.Lookup("nac.domain", "region=dev")
	if d.Reached || d.Absent != 2 {
		t.Errorf("a majority without the setting is no expectation: %+v", d)
	}
}

func TestServerListVoteUsesHostIdentity(t *testing.T) {
	t.Parallel()
	rows := []survey.Sample{
		sample("one", "", "", []string{"NTP.EXAMPLE", "ntp.example"}, ""),
		sample("two", "", "", []string{"ntp.example"}, ""),
	}
	d, _ := build(t, rows, 1).Lookup("ntp.servers", "global")
	if !d.Reached || d.Consensus != "ntp.example" || d.Values[0].Count != 2 {
		t.Errorf("two spellings of one server split the vote: %+v", d)
	}
}

func TestQuorum(t *testing.T) {
	t.Parallel()
	for _, q := range []float64{-1, 0, 1.01, math.NaN(), math.Inf(1)} {
		if _, err := survey.Build(nil, q); !errors.Is(err, survey.ErrInvalidQuorum) {
			t.Errorf("Build with quorum %v: %v", q, err)
		}
	}
}

func TestApplicableEvidenceDenominator(t *testing.T) {
	t.Parallel()
	peers := []string{"192.0.2.1"}
	rows := []survey.Sample{
		sample("one", "a", "site", peers, ""), sample("two", "a", "site", peers, ""), sample("three", "a", "site", peers, ""),
		sample("absent", "a", "site", nil, ""), sample("partial", "a", "site", peers, ""),
		sample("missing", "a", "site", nil, ""), sample("unsupported", "a", "site", nil, ""),
	}
	rows[4].Coverage = rows[4].Coverage.With(baseline.FacetNTP, evidence.StatusPartial)
	rows[5].Posture = nil
	rows[6].Posture = nil
	rows[6].Coverage = rows[6].Coverage.With(baseline.FacetNTP, evidence.StatusUnsupported)
	s := build(t, rows, 0.6)
	d, _ := s.Lookup("ntp.servers", "global")
	if s.Devices != 7 || d.Eligible != 6 || d.Observed != 3 || d.Unknown != 2 || d.Absent != 1 || d.Unsupported != 1 {
		t.Errorf("wrong evidence denominator: %+v", d)
	}
	if d.Reached || d.Share != 0.5 || len(d.Values) != 1 || d.Values[0].Count != 3 {
		t.Errorf("incomplete evidence voted: %+v", d)
	}
	// A large number of abstentions does not tie a real setting at lower quorum.
	rows = append(rows, sample("also absent", "a", "site", nil, ""), sample("still absent", "a", "site", nil, ""))
	d, _ = build(t, rows, 0.375).Lookup("ntp.servers", "global")
	if !d.Reached || d.Tied || d.Share != 0.375 || d.Consensus != peers[0] {
		t.Errorf("absent settings cast votes: %+v", d)
	}
}

func TestTiedDraft(t *testing.T) {
	t.Parallel()
	s := build(t, []survey.Sample{sample("one", "", "", []string{"192.0.2.1"}, ""), sample("two", "", "", []string{"192.0.2.2"}, "")}, 0.5)
	d, _ := s.Lookup("ntp.servers", "global")
	if !d.Tied || d.Reached || d.Consensus != "" || d.Share != 0.5 {
		t.Errorf("tied values: %+v", d)
	}
	body, err := s.Draft()
	if err != nil || strings.Contains(string(body), "ntp.servers") {
		t.Errorf("tied draft: %s, %v", body, err)
	}
}

func TestSurvey_Draft(t *testing.T) {
	t.Parallel()
	body, err := build(t, fleet(), 0.5).Draft()
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if strings.Contains(text, "${region}") {
		t.Errorf("draft guessed an unsupported regional pattern:\n%s", text)
	}
	for _, want := range []string{"name: region-lab", "name: region-dev", "- 198.51.100.1"} {
		if !strings.Contains(text, want) {
			t.Errorf("draft lacks %q:\n%s", want, text)
		}
	}
	p, err := policy.Decode(body)
	if err != nil {
		t.Fatalf("draft is not a valid policy: %v\n%s", err, text)
	}
	if err := p.Validate([]assess.RuleID{"ntp.servers", "nac.domain", "aaa.servers", "logging.hosts",
		"snmp.trap_hosts", "clock.timezone"}); err != nil {
		t.Fatal(err)
	}
}

func TestRegionalTemplateKeepsSiteExceptions(t *testing.T) {
	t.Parallel()
	rows := []survey.Sample{sample("east1", "east", "Blue", nil, "east"), sample("east2", "east", "Blue", nil, "east"),
		sample("west", "west", "Green", nil, "west"), sample("annex", "east", "Island", nil, "partner")}
	s := build(t, rows, 0.6)
	encoded, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var restored survey.Survey
	if err := json.Unmarshal(encoded, &restored); err != nil {
		t.Fatal(err)
	}
	body, err := restored.Draft()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "${region}") || strings.Contains(string(body), "site-Blue") || strings.Contains(string(body), "site-Green") {
		t.Fatalf("draft did not use inventory parent regions:\n%s", body)
	}
	p, err := policy.Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		r, err := p.Resolve(row.Device, time.Time{}, []assess.RuleID{"nac.domain"})
		if err != nil || r.Policy.Rules["nac.domain"].Params["domain"] != row.Posture.NAC.Bindings[0].Domain {
			t.Errorf("effective policy for %s: %v %v", row.Device.Name, r.Policy.Rules, err)
		}
	}
	unlabeled := append(slices.Clone(rows), sample("unlabeled", "", "Harbor", nil, "harbor"))
	body, err = build(t, unlabeled, 0.6).Draft()
	if err != nil || strings.Contains(string(body), "${region}") {
		t.Errorf("region template for unlabeled device: %s %v", body, err)
	}
}

func TestEffectivePathVotes(t *testing.T) {
	t.Parallel()
	row := sample("switch", "", "", []string{"192.0.2.1", "192.0.2.2"}, "one")
	p := row.Posture
	p.Time.NTP[0].Source = "Loopback1"
	p.NAC.Bindings = append(p.NAC.Bindings, baseline.NACDomain{Domain: "two"})
	for _, name := range []string{"default", "inbound"} {
		p.AAA.Groups = append(p.AAA.Groups, baseline.ServerGroup{Name: name, Servers: []baseline.Server{{Host: name + ".example"}}})
		p.AAA.Sets = append(p.AAA.Sets, baseline.MethodSet{Name: name, Login: baseline.MethodList{{Kind: baseline.MethodGroup, Group: name}}})
	}
	p.AAA.Default = "default"
	p.Lines = []baseline.Line{{Kind: baseline.LineVTY, MethodSet: "inbound", Protocols: []string{"ssh"}}}
	s := build(t, []survey.Sample{row}, 1)
	for _, id := range []string{"ntp.source", "nac.domain"} {
		d, _ := s.Lookup(id, "global")
		if d.Mixed != 1 || d.Observed != 1 || d.Reached || len(d.MixedExamples) != 1 || len(d.MixedExamples[0].Values) != 2 {
			t.Errorf("%s mixed paths voted: %+v", id, d)
		}
	}
	d, _ := s.Lookup("aaa.servers", "global")
	if d.Consensus != "inbound.example" {
		t.Errorf("wrong VTY management path: %+v", d)
	}
	p.Lines = append(p.Lines, baseline.Line{Kind: baseline.LineVTY, Protocols: []string{"ssh"}})
	p.Time.Source = "Loopback1"
	s = build(t, []survey.Sample{row}, 1)
	d, _ = s.Lookup("aaa.servers", "global")
	if d.Mixed != 1 || d.Reached {
		t.Errorf("different AAA paths agreed: %+v", d)
	}
	d, _ = s.Lookup("ntp.source", "global")
	if !d.Reached || d.Consensus != "Loopback1" {
		t.Errorf("effective source did not agree: %+v", d)
	}
	body, err := s.Draft()
	if err != nil || strings.Contains(string(body), "ntp.source") || strings.Contains(string(body), "aaa.servers") || strings.Contains(string(body), "nac.domain") {
		t.Errorf("drafted an unusable policy value: %s %v", body, err)
	}
	row.Coverage = row.Coverage.With(baseline.FacetManagementPaths, evidence.StatusPartial)
	d, _ = build(t, []survey.Sample{row}, 1).Lookup("aaa.servers", "global")
	if d.Unknown != 1 || d.Observed != 0 {
		t.Errorf("partial VTY bindings supported a vote: %+v", d)
	}
}

func TestSurveyUsesEffectiveAAAOrderAndCoverage(t *testing.T) {
	t.Parallel()
	row := sample("test", "lab", "LAB1", nil, "")
	p := row.Posture
	p.AAA = baseline.AAA{
		Default: "login",
		Sets: []baseline.MethodSet{{Name: "login", Login: baseline.MethodList{
			{Kind: baseline.MethodGroup, Group: "first"}, {Kind: baseline.MethodGroup, Group: "second"},
		}}},
		Groups: []baseline.ServerGroup{
			{Name: "first", Servers: []baseline.Server{
				{Host: "192.0.2.1", Rank: baseline.RankPrimary}, {Host: "192.0.2.2", Rank: baseline.RankSecondary},
			}},
			{Name: "second", Servers: []baseline.Server{{Host: "192.0.2.3", Rank: baseline.RankPrimary}}},
		},
	}
	missing := sample("other", "lab", "LAB1", nil, "")
	missing.Posture.AAA = p.AAA
	missing.Posture.AAA.Groups = p.AAA.Groups[:1]
	missing.Coverage = baseline.NewTally("other", "comware", baseline.Facets()...).Result(missing.Posture).Coverage
	d, _ := build(t, []survey.Sample{row, missing}, 0.5).Lookup("aaa.servers", "global")
	if d.Eligible != 2 || d.Unknown != 1 || !d.Reached || d.Consensus != "192.0.2.1 > 192.0.2.2 > 192.0.2.3" {
		t.Fatalf("invalid method order or vote: %+v", d)
	}
}

func TestRegionalTemplateIgnoresUnsupportedRegions(t *testing.T) {
	t.Parallel()
	rows := []survey.Sample{
		sample("one", "east", "Blue", nil, "east"), sample("two", "west", "Green", nil, "west"),
		sample("firewall", "north", "Other", nil, ""),
	}
	rows[2].Coverage = rows[2].Coverage.With(baseline.FacetNAC, evidence.StatusUnsupported)
	body, err := build(t, rows, 1).Draft()
	if err != nil || !strings.Contains(string(body), "${region}") {
		t.Fatalf("unsupported region suppressed a valid template: %s, %v", body, err)
	}
	delete(rows[2].Device.Labels, "region")
	body, err = build(t, rows, 1).Draft()
	if err != nil || strings.Contains(string(body), "${region}") {
		t.Fatalf("generated unresolvable template for an unlabeled device: %s, %v", body, err)
	}
}

func TestDraftScopeRoundTrip(t *testing.T) {
	t.Parallel()
	for _, literal := range []string{"DC West", "A,site=B", "A\tB", "zone,"} {
		for _, row := range []survey.Sample{
			sample("one", "", literal, []string{"192.0.2.1"}, ""),
			sample("one", literal, "", []string{"192.0.2.1"}, ""),
		} {
			rows := []survey.Sample{row, sample("two", "", "", []string{"192.0.2.2"}, "")}
			if _, err := build(t, rows, 1).Draft(); err == nil {
				t.Errorf("accepted ambiguous selector literal %q", literal)
			}
		}
	}
	rows := []survey.Sample{
		sample("one", "", "dc=west", []string{"192.0.2.1"}, ""),
		sample("two", "", "dc-west", []string{"192.0.2.2"}, ""),
	}
	body, err := build(t, rows, 1).Draft()
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		r, err := p.Resolve(row.Device, time.Time{}, []assess.RuleID{"ntp.servers"})
		if err != nil {
			t.Fatal(err)
		}
		servers, ok := r.Policy.Rules["ntp.servers"].Params["servers"].([]any)
		if !ok || len(servers) != 1 || servers[0] != row.Posture.Time.NTP[0].Host {
			t.Errorf("%s resolved to %+v", row.Device.Site, servers)
		}
	}
}

func TestDraftLiteralPolicyReferences(t *testing.T) {
	t.Parallel()
	row := sample("one", "east", "", nil, "${label.site}")
	if _, err := build(t, []survey.Sample{row}, 1).Draft(); err == nil {
		t.Error("treated observed data as a policy variable")
	}
}

func TestMonitoringSurveyUsesSpecificCoverage(t *testing.T) {
	t.Parallel()
	rows := []survey.Sample{sample("one", "", "", nil, ""), sample("two", "", "", nil, "")}
	for _, dim := range []evidence.Dimension{baseline.FacetLoggingSource, baseline.FacetNTPSource, baseline.FacetSNMPTrapHosts} {
		rows[0].Coverage = rows[0].Coverage.With(dim, evidence.StatusUnsupported)
		rows[1].Coverage = rows[1].Coverage.With(dim, evidence.StatusPartial)
	}
	s := build(t, rows, 1)
	for _, check := range []string{"logging.source", "ntp.source", "snmp.trap_hosts"} {
		d, ok := s.Lookup(check, "global")
		if !ok || d.Eligible != 1 || d.Unsupported != 1 || d.Unknown != 1 || d.Absent != 0 || d.Reached {
			t.Errorf("%s: %+v", check, d)
		}
	}
}

func TestTrapConsensusExcludesDisabledSNMP(t *testing.T) {
	t.Parallel()
	on, off := sample("on", "", "", nil, ""), sample("off", "", "", nil, "")
	on.Posture.SNMP.State, off.Posture.SNMP.State = baseline.StateEnabled, baseline.StateDisabled
	on.Posture.SNMP.TrapHosts = []baseline.Server{{Host: "192.0.2.1"}}
	off.Posture.SNMP.TrapHosts = []baseline.Server{{Host: "192.0.2.2"}}
	const id = "snmp.trap_hosts"
	d, _ := build(t, []survey.Sample{on, off}, 1).Lookup(id, "global")
	if d.Eligible != 1 || d.NotApplicable != 1 || d.Observed != 1 || d.Consensus != "192.0.2.1" || !d.Reached {
		t.Fatalf("disabled trap host voted: %+v", d)
	}
	if _, ok := survey.Observed(off.Posture, off.Coverage)[id]; ok {
		t.Fatal("disabled SNMP reported a trap observation")
	}
}

func TestReferenceValuesAreNeverVotes(t *testing.T) {
	t.Parallel()
	strong := sample("A", "lab", "lab1", []string{"192.0.2.1"}, "")
	weak := sample("B", "lab", "lab1", []string{"192.0.2.1"}, "")
	weak.RecommendationEligible = false
	for _, rows := range [][]survey.Sample{{strong, weak}, {weak}} {
		s := build(t, rows, 0.6)
		for _, scope := range []string{"global", "region=lab", "site=lab1"} {
			d, ok := s.Lookup("ntp.servers", scope)
			if !ok || d.Eligible != len(rows) || d.Unknown != 1 || d.Observed != len(rows)-1 || d.Reached || d.Share >= 0.6 || len(d.ReferenceValues) != 1 || d.ReferenceValues[0].Count != 1 || d.ReferenceValues[0].Devices[0] != "B" {
				t.Fatalf("%s used a reference as a vote: %+v", scope, d)
			}
		}
		draft, err := s.Draft()
		if err != nil || strings.Contains(string(draft), "ntp.servers") {
			t.Fatalf("draft included a reference: %s %v", draft, err)
		}
	}
}

func TestObservedRulesSkipsUnrequestedAndDisabled(t *testing.T) {
	t.Parallel()
	s := sample("A", "lab", "lab1", []string{"192.0.2.1"}, "lab")
	values := survey.ObservedRules(s.Posture, s.Coverage, []assess.RuleOutcome{{Rule: "ntp.servers", State: assess.RuleRan}, {Rule: "nac.domain", State: assess.RuleDisabled}})
	if len(values) != 1 || !slices.Equal(values["ntp.servers"], []string{"192.0.2.1"}) {
		t.Fatalf("observed %+v", values)
	}
	if v := survey.ObservedRules(s.Posture, s.Coverage, nil); len(v) > 0 {
		t.Fatalf("no rule ran: %+v", v)
	}
}

func TestDuplicateDeviceCannotBreakTie(t *testing.T) {
	t.Parallel()
	a := sample("a", "west", "W1", []string{"192.0.2.1"}, "")
	b := sample("b", "west", "W1", []string{"192.0.2.2"}, "")
	a.Device.ID, b.Device.ID = "one", "two"
	again := a
	again.Device.Name = "renamed"
	if _, err := survey.Build([]survey.Sample{a, b, again}, 0.6); !errors.Is(err, survey.ErrDuplicateDevice) {
		t.Fatalf("duplicate ID accepted: %v", err)
	}
	if _, err := survey.BuildObservations([]survey.Observation{survey.Measure(a), survey.Measure(again)}, 0.6); !errors.Is(err, survey.ErrDuplicateDevice) {
		t.Fatalf("duplicate measurement accepted: %v", err)
	}
}
