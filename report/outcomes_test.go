package report_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

func TestPortOutcomesRequirePositiveEvidence(t *testing.T) {
	t.Parallel()
	const id = "nac.ports"
	observed := func(at time.Time, state string, source cache.Source, policy string) []assess.Observation {
		d := report.Device{
			Device:     device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1")},
			Source:     report.Source{Status: backup.StatusAvailable, Identity: cache.IdentityMatched, CapturedAt: at, Digest: evidence.DigestString("config"), Origin: source},
			Rules:      []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}},
			PortAccess: &baseline.PortAssessment{Status: baseline.PortsEvaluated},
		}
		if state != "" {
			d.PortAccess.Ports = []baseline.PortDecision{{Name: "GE1/0/1", State: state}}
		}
		r := report.Report{Checks: []report.Check{{ID: id, Severity: assess.SeverityHigh, Definition: evidence.DigestString(policy)}}, Devices: []report.Device{d}}
		rows, err := r.Outcomes("batch")
		if err != nil || len(rows) != 1 || rows[0].ObservationID == "" {
			t.Fatalf("missing outcome: %v, %v", rows, err)
		}
		return rows
	}
	now := time.Now()
	before := observed(now, baseline.PortFail, cache.SourceCollected, "policy")
	for _, tc := range []struct {
		port, policy, want string
		source             cache.Source
	}{
		{baseline.PortPass, "policy", "resolved", cache.SourceCollected},
		{baseline.PortPass, "new", "incomparable", cache.SourceCollected},
		{baseline.PortPass, "policy", "incomparable", cache.SourceReused},
		{baseline.PortUncertain, "policy", "incomparable", cache.SourceCollected},
		{baseline.PortExcluded, "policy", "incomparable", cache.SourceCollected},
		{"", "policy", "incomparable", cache.SourceCollected},
	} {
		after := observed(now.Add(time.Minute), tc.port, tc.source, tc.policy)
		diff := assess.Compare(before, after)
		if len(diff) == 0 {
			t.Fatal("missing transition")
		}
		for _, d := range diff {
			if d.State != tc.want {
				t.Errorf("case %v gave %+v", tc, d)
			}
		}
	}
}
