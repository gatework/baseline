package repairvendor_test

import (
	"slices"
	"testing"

	"github.com/gatework/baseline/internal/repairvendor"
)

func TestLegacyHostTemplatesBindEffectiveEndpoints(t *testing.T) {
	for _, tc := range []struct{ file, platform, existing, attrs string }{
		{"remediate/campus.txt", "h3c", "198.51.100.22", " port=5141"},
		{"backup/LAB2-LEF01-192.0.2.21.txt", "cisco_nxos", "198.51.100.20", " port=514 vrf=management source=mgmt0"},
	} {
		in := input(t, tc.file, tc.platform, "logging.hosts")
		probes := []string{tc.existing, "198.51.100.23"}
		in.Params["logging.hosts"] = map[string]any{"servers": probes, "order": "strict", "min": 2}
		r := repairvendor.Render(in)
		if len(r.Stages) != 1 {
			t.Fatalf("%s: %+v", tc.platform, r)
		}
		st := r.Stages[0]
		if !slices.Equal(st.Targets, probes) || !slices.Equal(st.ConfigTargets, []string{probes[0] + tc.attrs, probes[1] + tc.attrs}) {
			t.Fatalf("%s: %+v", tc.platform, st)
		}
	}
}
