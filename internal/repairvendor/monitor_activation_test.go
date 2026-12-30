package repairvendor_test

import (
	"testing"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/baseline/internal/repairvendor"
	"github.com/gatework/baseline/remediate"
)

func TestFirstMonitoringTarget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		platform, base, ntp, logging string
		linked                       bool
	}{
		{"cisco_ios", "version 17.6\nhostname leaf\n", "ntp server ", "logging host ", true},
		{"cisco_nxos", "version 10.4\nhostname leaf\n", "ntp server ", "logging server ", true},
		{"h3c", "#\n version 7.1.070, Release 6351P06\n#\n sysname core\n#\n ntp-service enable\n", " ntp-service unicast-server ", " info-center loghost ", false},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			t.Parallel()
			for _, id := range []assess.RuleID{"ntp.servers", "logging.hosts"} {
				prefix := tc.logging
				if id == "ntp.servers" {
					prefix = tc.ntp
				}
				first := inputText(t, tc.base, tc.platform, id)
				next := inputText(t, tc.base+prefix+"198.51.100.10\n", tc.platform, id)
				linked := id == "ntp.servers" && tc.linked
				changed := first.Posture.Time.NTPState != next.Posture.Time.NTPState || first.Posture.Logging.State != next.Posture.Logging.State
				if changed != linked {
					t.Fatalf("%s model state change: %t", id, changed)
				}
				for i, in := range []remediate.RenderInput{first, next} {
					in.Params[id] = map[string]any{"servers": []string{"198.51.100.10", "198.51.100.11"}, "min": 2, "order": "any"}
					r := repairvendor.Render(in)
					if i == 0 && linked {
						if r.Status != remediate.Blocked || len(r.Stages) > 0 || !r.ManualDesign || r.Reason != "ntp_activation_review" {
							t.Errorf("%s first target activates service without explicit review", id)
						}
					} else if r.Status != remediate.Manual || len(r.Stages) != 1 {
						t.Errorf("%s independent target count=%d unexpectedly blocked: %s", id, i, r.Reason)
					}
				}
			}
		})
	}
}
