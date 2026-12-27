package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/report"
)

func TestAssessmentUsesEffectivePolicyAndStatus(t *testing.T) {
	t.Parallel()
	const id = "service.telnet"
	d := report.Device{
		Device: device.Device{ID: "sw"},
		Policy: map[assess.RuleID]assess.RulePolicy{id: {Severity: assess.SeverityLow}},
		Rules:  []assess.RuleOutcome{{Rule: id, State: assess.RuleDisabled}},
		Error:  "read_failed",
	}
	r := checkResult{
		Collection: &bootstrap.Collection{ID: "test"},
		Checks:     []report.Check{{ID: id, Severity: assess.SeverityHigh}}, Devices: []report.Device{d},
	}
	rows := assessmentRows(r)
	if len(rows) != 1 || rows[0].Status != "disabled" || rows[0].Severity != "low" || rows[0].ObservationID != "" {
		t.Fatalf("inconsistent published rows: %+v", rows)
	}
}

func TestExplainPartialACLWithFinding(t *testing.T) {
	t.Parallel()
	for id, dim := range map[assess.RuleID]evidence.Dimension{
		"service.ssh_acl": baseline.FacetSSHACLSources, "snmp.community_acl": baseline.FacetSNMPACLSources,
	} {
		cov, err := evidence.NewCoverage(map[evidence.Dimension]evidence.Status{dim: evidence.StatusPartial})
		if err != nil {
			t.Fatal(err)
		}
		d := report.Device{
			Coverage: cov, Rules: []assess.RuleOutcome{{Rule: id, State: assess.RuleRan}},
			Results: []report.Result{{Finding: assess.Finding{Rule: id}}},
			Issues:  []evidence.Issue{{Fields: []evidence.Field{{Key: "facet", Value: string(dim)}}}},
		}
		x := explainDevice(report.Check{ID: id}, d, time.Time{})
		if x.Complete || x.Status != report.StatusFail || len(x.Issues) != 1 || x.Coverage[dim] != evidence.StatusPartial {
			t.Errorf("partial evidence missing from %s: %+v", id, x)
		}
	}
}

func TestReadAssessmentVersions(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "report.json")
	for _, version := range []int{1, 2, 3, 4, 5, 6} {
		body := fmt.Sprintf(`{"schema":"gatework.operation.v2","operation":"baseline.check","result_version":1,"status":"ok","result":{"schema_version":%d,"checks":[{"id":"a"}]}}`, version)
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := readReport(file)
		if (err == nil) != (version >= 2 && version <= report.SchemaVersion) {
			t.Errorf("unexpected schema %d result: %v", version, err)
		}
	}
}
