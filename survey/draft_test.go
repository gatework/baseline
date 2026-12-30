package survey_test

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/survey"
	"github.com/gatework/netops/v2/evidence"
)

func TestDraftRechecksQuorumAfterRoundTrip(t *testing.T) {
	t.Parallel()

	strong := sample("sw1", "east", "east1", []string{"192.0.2.1"}, "")
	weak := sample("sw2", "east", "east1", []string{"192.0.2.1"}, "")
	weak.RecommendationEligible = false
	s := build(t, []survey.Sample{strong, weak}, 0.5)
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var restored survey.Survey
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Draft(); err != nil {
		t.Fatalf("valid half-quorum draft: %v", err)
	}

	// A saved majority cannot support a stricter threshold without a fresh tally.
	restored.Quorum = 1
	if body, err := restored.Draft(); err == nil || len(body) != 0 {
		t.Fatalf("one verified vote out of two produced a unanimous policy: %s", body)
	}
}

func TestDraftRejectsUnsupportedConsensus(t *testing.T) {
	t.Parallel()

	const host = "192.0.2.1"
	for _, tc := range []struct {
		name, scope string
		change      func(*survey.Distribution)
	}{
		{"reference_only", "global", func(d *survey.Distribution) {
			d.ReferenceValues, d.Values = d.Values, nil
			d.Unknown, d.Observed = d.Observed, 0
		}},
		{"tie", "region=east", func(d *survey.Distribution) {
			d.Values[0].Count = 1
			d.Values = append(d.Values, survey.Value{Value: "192.0.2.2", Count: 1})
		}},
		{"mixed", "site=east1", func(d *survey.Distribution) { d.Mixed = d.Observed }},
		{"stale_winner", "site=east1", func(d *survey.Distribution) { d.Consensus = "192.0.2.2" }},
		{"missing_denominator", "global", func(d *survey.Distribution) { d.Eligible = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rows := []survey.Sample{
				sample("sw1", "east", "east1", []string{host}, ""),
				sample("sw2", "east", "east1", []string{host}, ""),
			}
			s := build(t, rows, 0.5)
			for i, d := range s.Distributions {
				if d.Check == "ntp.servers" && d.Scope == tc.scope {
					tc.change(&s.Distributions[i])
				}
			}
			if body, err := s.Draft(); err == nil || len(body) != 0 {
				t.Fatalf("inconsistent consensus produced a draft: %s", body)
			}
		})
	}
}

func TestDraftRejectsDuplicateRegions(t *testing.T) {
	t.Parallel()

	s := build(t, []survey.Sample{
		sample("sw1", "east", "", nil, "east"),
		sample("sw2", "", "", nil, "west"),
	}, 1)
	d, ok := s.Lookup("nac.domain", "region=east")
	if !ok || !d.Reached {
		t.Fatal("missing test region")
	}
	// A duplicated row must not stand in for the unlabeled device.
	s.Distributions = append(s.Distributions, d)
	if body, err := s.Draft(); err == nil || len(body) != 0 {
		t.Fatalf("invented a region template from one duplicated region: %s", body)
	}
}

func TestDraftRejectsSplitRunnerUp(t *testing.T) {
	t.Parallel()

	rows := []survey.Sample{
		sample("sw1", "", "", []string{"192.0.2.1"}, ""),
		sample("sw2", "", "", []string{"192.0.2.1"}, ""),
		sample("sw3", "", "", []string{"192.0.2.2"}, ""),
		sample("sw4", "", "", []string{"192.0.2.3"}, ""),
	}
	s := build(t, rows, 0.5)
	for i := range s.Distributions {
		d := &s.Distributions[i]
		if d.Check == "ntp.servers" {
			d.Values[2].Value = d.Values[1].Value
		}
	}
	if body, err := s.Draft(); err == nil || len(body) != 0 {
		t.Fatalf("two equal buckets hid a tie: %s", body)
	}
}

func TestDraftRejectsInconsistentPopulation(t *testing.T) {
	t.Parallel()
	rows := []survey.Sample{
		sample("one", "east", "A", []string{"192.0.2.1"}, "east"),
		sample("two", "west", "B", []string{"192.0.2.1"}, "west"),
		sample("three", "", "", []string{"192.0.2.1"}, ""),
	}
	rows[2].Coverage = rows[2].Coverage.With(baseline.FacetNAC, evidence.StatusUnsupported)
	for _, tc := range []struct {
		name, check, scope string
		change             func(*survey.Distribution)
	}{
		{"shrunken global", "ntp.servers", "global", func(d *survey.Distribution) {
			d.Eligible, d.Observed, d.Values[0].Count = 1, 1, 1
		}},
		{"region template counts unlabeled device", "nac.domain", "region=east",
			func(d *survey.Distribution) { d.Unsupported++ }},
		{"site size differs between rules", "ntp.servers", "site=A",
			func(d *survey.Distribution) { d.NotApplicable++ }},
		{"negative eligible", "logging.hosts", "site=A",
			func(d *survey.Distribution) { d.Eligible, d.Unsupported = -1, 2 }},
		{"negative unsupported", "ntp.servers", "region=east",
			func(d *survey.Distribution) { d.Unsupported, d.NotApplicable = -1, 1 }},
		{"negative not applicable", "ntp.servers", "site=A",
			func(d *survey.Distribution) { d.NotApplicable, d.Unsupported = -1, 1 }},
		{"overflow", "logging.hosts", "site=B", func(d *survey.Distribution) {
			d.Eligible, d.Unsupported, d.NotApplicable = math.MaxInt, math.MaxInt, 3
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := build(t, rows, 1)
			for i, d := range s.Distributions {
				if d.Check == tc.check && d.Scope == tc.scope {
					tc.change(&s.Distributions[i])
				}
			}
			if body, err := s.Draft(); err == nil || len(body) != 0 {
				t.Fatalf("inconsistent scope population produced a draft: %s", body)
			}
		})
	}
}

func TestDraftPartialScopePopulations(t *testing.T) {
	t.Parallel()
	rows := []survey.Sample{
		sample("one", "east", "A", []string{"192.0.2.1"}, ""),
		sample("two", "west", "B", []string{"192.0.2.2"}, ""),
	}
	s := build(t, rows, 1)
	region, _ := s.Lookup("ntp.servers", "region=east")
	site, _ := s.Lookup("ntp.servers", "site=A")
	for _, d := range []survey.Distribution{region, site} {
		// A partial survey can skip scopes and rules. The same two devices
		// can appear in both a site and a region.
		partial := survey.Survey{Devices: 2, Quorum: 1, MinSamples: 1, Distributions: []survey.Distribution{region, site}}
		if _, err := partial.Draft(); err != nil {
			t.Fatalf("valid partial survey: %v", err)
		}
		d.Scope = strings.SplitN(d.Scope, "=", 2)[0] + "=other"
		d.Unsupported = 1
		partial.Distributions = append(partial.Distributions, d)
		if body, err := partial.Draft(); err == nil || len(body) != 0 {
			t.Fatalf("scope totals exceeded the whole fleet: %s", body)
		}
	}
}
