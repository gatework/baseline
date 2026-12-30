package survey_test

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/survey"
)

func TestSupportThresholdAndIndependentDevices(t *testing.T) {
	t.Parallel()
	hosts := []string{"192.0.2.1"}
	rows := []survey.Sample{
		sample("one", "east", "small", hosts, ""), sample("two", "east", "small", hosts, ""),
		sample("three", "east", "west", hosts, ""), sample("four", "east", "west", hosts, ""),
	}
	rows[3].RecommendationEligible = false
	for _, tc := range []struct {
		n       int
		scope   string
		support int
		reason  string
	}{
		{n: 1, scope: "global", support: 1, reason: "insufficient_samples"},
		{n: 2, scope: "global", support: 2, reason: "insufficient_samples"},
		{n: 4, scope: "region=east", support: 3},
		{n: 4, scope: "site=small", support: 2, reason: "insufficient_samples"},
		{n: 4, scope: "site=west", support: 1, reason: "insufficient_samples"},
	} {
		s, err := survey.Build(rows[:tc.n], 0.6)
		if err != nil || s.MinSamples != 3 {
			t.Fatalf("threshold %d, err %v", s.MinSamples, err)
		}
		d, ok := s.Lookup("ntp.servers", tc.scope)
		if !ok || d.Support != tc.support || d.Reason != tc.reason || d.Reached != (tc.reason == "") {
			t.Errorf("case %+v, distribution %+v", tc, d)
		}
		if tc.n < 3 {
			body, err := s.Draft()
			if err != nil || len(body) != 0 {
				t.Errorf("small sample produced %q (%v)", body, err)
			}
		}
	}
	rows[2].Device.ID = ""
	s, err := survey.Build(rows, 0.5)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := s.Lookup("ntp.servers", "global")
	if d.Support != 2 || d.Unknown != 2 || d.Reached {
		t.Fatalf("ineligible votes: %+v", d)
	}
	rows[2].Device.Mgmt = netip.MustParseAddr("192.0.2.10")
	duplicate := rows[2]
	duplicate.Device.Name = "renamed"
	if _, err := survey.Build(append(rows, duplicate), 0.5); !errors.Is(err, survey.ErrDuplicateDevice) {
		t.Errorf("duplicate management identity: %v", err)
	}
	duplicate.Device.ID = "new-inventory-id"
	duplicate.Device.Mgmt = netip.MustParseAddr("::ffff:192.0.2.10")
	if _, err := survey.Build(append(rows, duplicate), 0.5); !errors.Is(err, survey.ErrDuplicateDevice) {
		t.Errorf("renamed device with mapped address: %v", err)
	}
}

func TestDraftRetainsExplicitMinimumAndDefaults(t *testing.T) {
	t.Parallel()
	peers := []string{"192.0.2.5"}
	rows := []survey.Sample{
		sample("SW01", "", "", peers, ""),
		sample("SW010", "", "", peers, ""),
		sample("SW02", "", "", peers, ""),
	}
	s, err := survey.Build(rows, 1)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.Draft()
	if err != nil || strings.Contains(string(raw), "min:") || strings.Contains(string(raw), "order:") {
		t.Fatalf("inferred policy control from observed count: %s (%v)", raw, err)
	}
	const id assess.RuleID = "ntp.servers"
	minimum := survey.Minimum{Check: string(id), Count: 4, DeviceID: "SW01"}
	raw, err = s.DraftWithMinimums([]survey.Minimum{minimum})
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		got, err := p.Resolve(row.Device, time.Time{}, []assess.RuleID{id})
		if err != nil {
			t.Fatal(err)
		}
		floor, explicit := got.Policy.Rules[id].Params["min"]
		if (row.Device.ID == "SW01") != explicit || explicit && floor != 4 {
			t.Fatalf("minimum scope for %s: %v (%s)", row.Device.ID, floor, raw)
		}
	}
	if _, err := s.DraftWithMinimums([]survey.Minimum{minimum, minimum}); err == nil {
		t.Fatal("duplicate minimum accepted")
	}
	minimum.DeviceID = "SW01,id=SW010"
	if _, err := s.DraftWithMinimums([]survey.Minimum{minimum}); err == nil {
		t.Fatal("ambiguous selector accepted")
	}
	s.MinSamples = 4
	if body, err := s.Draft(); err == nil || len(body) != 0 {
		t.Fatal("reused stale consensus below threshold")
	}
}

func TestExactEndpointIdentity(t *testing.T) {
	t.Parallel()
	const host = "192.0.2.19"
	rows := []survey.Sample{}
	for _, name := range []string{"a", "b", "c", "d"} {
		row := sample(name, "region", "site", []string{host}, "")
		row.Posture.Logging.Hosts = []baseline.Server{{Host: host, VRF: "green"}}
		row.Posture.Logging.Source = "loopback2"
		row.Posture.Time.Source = "loopback1"
		row.Posture.Time.NTP[0].VRF = "blue"
		rows = append(rows, row)
	}
	rows[0].Posture.Logging.Hosts[0].Source = "loopback2"
	rows[1].Posture.Logging.Hosts[0].Port = 514
	rows[1].Posture.Time.NTP[0].Port = 123
	rows[3].Posture.Time.NTP[0].VRF = "red"
	rows[3].Posture.Logging.Hosts[0].Port = 1514
	for _, exact := range []bool{false, true} {
		opts := survey.Options{ExactEndpoints: exact}
		s, err := opts.Build(rows, 0.6)
		if err != nil {
			t.Fatal(err)
		}
		for rule, want := range map[string]string{
			"ntp.servers":   host + " port=123 vrf=blue source=loopback1",
			"logging.hosts": host + " port=514 vrf=green source=loopback2",
		} {
			d, _ := s.Lookup(rule, "global")
			if !exact {
				if d.Consensus != host || d.Param != "servers" || d.Support != 4 {
					t.Errorf("host mode: %+v", d)
				}
				continue
			}
			if d.Param != "endpoints" || d.Consensus != want || len(d.Values) != 2 || d.Support != 3 {
				t.Errorf("exact: %+v", d)
			}
			eps, err := check.ParseEndpoints(survey.Split(d.Consensus), rule == "ntp.servers")
			if err != nil || len(eps) != 1 || eps[0].String() != want {
				t.Errorf("invalid endpoint: %v %v", eps, err)
			}
		}
		if !exact {
			continue
		}
		body, err := s.Draft()
		if err != nil || strings.Contains(string(body), "servers: [") || !strings.Contains(string(body), "endpoints:") {
			t.Fatalf("draft: %q %v", body, err)
		}
		wire, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		var decoded survey.Survey
		if err := json.Unmarshal(wire, &decoded); err != nil {
			t.Fatal(err)
		}
		decoded.ExactEndpoints = false
		if _, err := decoded.Draft(); err == nil {
			t.Fatal("silently downgraded precise endpoint to host")
		}
	}
}

func TestExactEndpointEvidenceAndInvalidValues(t *testing.T) {
	t.Parallel()
	o := survey.Options{ExactEndpoints: true}
	row := sample("a", "", "", []string{"192.0.2.1"}, "")
	row.Posture.Time.NTP = append(row.Posture.Time.NTP, baseline.Server{Host: "ntp.example"})
	row.Posture.Logging.Hosts = []baseline.Server{{Host: "192.0.2.2", VRF: "branch"}}
	row.Coverage = row.Coverage.With(baseline.FacetLoggingSource, evidence.StatusPartial)
	s, err := o.Build([]survey.Sample{row}, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"ntp.servers", "logging.hosts"} {
		d, _ := s.Lookup(rule, "global")
		if d.Unknown != 1 || d.Support != 0 || d.Reason != "no_votes" {
			t.Errorf("partial endpoint: %+v", d)
		}
	}
	if _, err := o.BuildObservations([]survey.Observation{survey.Measure(row)}, 1); err == nil {
		t.Fatal("combined different endpoint identity modes")
	}
}
