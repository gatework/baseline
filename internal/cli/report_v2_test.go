package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"
)

// The full report viewer and the streaming recheck path must agree on the
// operation, outer schema and both version layers before trusting an archive.
func TestReportV2ReplayContract(t *testing.T) {
	t.Parallel()
	const valid = `{"schema":"gatework.operation.v2","operation":"baseline.check","result_version":1,"status":"ok","result":{"schema_version":6,"devices":[],"checks":[{"id":"ntp.servers"}]}}`
	history := strings.Replace(valid, `"schema_version":6`, `"schema_version":5`, 1)
	if _, err := decodeReport(t.Context(), strings.NewReader(history), &reportBinding{historical: true}); err != nil {
		t.Fatalf("historical explanation: %v", err)
	}
	if _, err := decodeRecheckReport(t.Context(), strings.NewReader(history), device.Selector{}, nil, &reportBinding{}); err == nil {
		t.Fatal("old report used for formal verification")
	}
	file := filepath.Join(t.TempDir(), "report.json")
	for _, tc := range []struct {
		name, body string
		ok         bool
	}{
		{"check", valid, true},
		{"report", strings.Replace(valid, "baseline.check", "baseline.report", 1), true},
		{"legacy", strings.Replace(valid, "gatework.operation.v2", "baseline.check.v1", 1), false},
		{"wrong operation", strings.Replace(valid, "baseline.check", "baseline.change.apply", 1), false},
		{"missing operation", strings.Replace(valid, `"operation":"baseline.check",`, "", 1), false},
		{"result version", strings.Replace(valid, `"result_version":1`, `"result_version":2`, 1), false},
		{"inner version", strings.Replace(valid, `"schema_version":6`, `"schema_version":99`, 1), false},
		{"duplicate operation", strings.Replace(valid, `"operation":`, `"operation":"baseline.change.apply","operation":`, 1), false},
		{"duplicate inner version", strings.Replace(valid, `"schema_version":6`, `"schema_version":99,"schema_version":6`, 1), false},
		{"duplicate device IDs", strings.Replace(valid, `"devices":[]`, `"devices":[{"device":{"id":"d1"}},{"device":{"id":"d1"}}]`, 1), false},
		{"duplicate row results", strings.Replace(valid, `"devices":[]`, `"devices":[{"device":{"id":"sw"},"results":[{"finding":{"rule":"ntp.servers"}}],"results":[]}]`, 1), false},
		{"duplicate nested id", strings.Replace(valid, `"id":"ntp.servers"`, `"id":"a","id":"ntp.servers"`, 1), false},
		{"duplicate unselected member", strings.Replace(valid, `"devices":[]`, `"devices":[],"other":{"x":1,"x":2}`, 1), false},
		{"duplicate declarations", strings.Replace(valid, `"checks":[`, `"checks":[{"id":"ntp.servers"},`, 1), false},
		{"missing status", strings.Replace(valid, `"status":"ok",`, "", 1), false},
		{"failed", strings.Replace(valid, `"ok"`, `"failed"`, 1), false},
		{"partial", strings.Replace(valid, `"ok"`, `"partial"`, 1), true},
		{"findings", strings.Replace(valid, `"ok"`, `"findings"`, 1), true},
		{"truncated", valid[:len(valid)-1], false},
		{"second document", valid + valid, false},
	} {
		if err := os.WriteFile(file, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readReport(file); (err == nil) != tc.ok {
			t.Errorf("viewer %s: %v", tc.name, err)
		}
		if _, err := decodeRecheckReport(t.Context(), strings.NewReader(tc.body), device.Selector{}, nil, &reportBinding{}); (err == nil) != tc.ok {
			t.Errorf("recheck %s: %v", tc.name, err)
		}
	}
}
