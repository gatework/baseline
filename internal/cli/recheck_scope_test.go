package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/baseline/remediate"
)

func TestCurrentScopeDriftNeverClosesArchivedFinding(t *testing.T) {
	t.Parallel()
	for _, scope := range []string{"site: west", "role: core", "labels: {campus: west}"} {
		t.Run(scope, func(t *testing.T) {
			t.Parallel()
			f, first, finding := newIssueVerification(t)
			host := f.inv.All()[1]
			second := f.importConfig(t, host, verifyGood)
			batch := originalCollection(t, f, host, verifyGood, time.Now().UTC())
			code, body := f.command(t, "report", "--offline", "--snapshot", first, "--check", "clock.timezone")
			path := filepath.Join(t.TempDir(), "report.json")
			if !json.Valid(body) || os.WriteFile(path, body, 0600) != nil {
				t.Fatalf("original report failed: %d", code)
			}
			if code, raw := f.command(t, "check", "--offline", "--snapshot", second.ID, "--check", "clock.timezone", "--save", "evening"); code != ExitOK {
				t.Fatalf("save: %d %.400s", code, raw)
			}
			inventory := "devices:\n  - {id: b, name: core, platform: h3c, mgmt: 192.0.2.2, " + scope + "}\n"
			if err := os.WriteFile(f.profile.Inventory, []byte(inventory), 0600); err != nil {
				t.Fatal(err)
			}
			for _, pair := range [][]string{{"--snapshot", second.ID}, {"--collection-id", batch}} {
				t.Run(pair[0], func(t *testing.T) {
					got := verifyReceipt(t, f, finding, ExitIncomplete, "policy_changed", "--from", "shift", pair[0], pair[1])
					if got.Reason != "scope_changed" {
						t.Errorf("wrong scope decision: %+v", got)
					}
				})
				code, raw := f.command(t, "issues", "handoff", "--before", "shift", "--after", "evening", pair[0], pair[1])
				var doc struct{ Result shiftResult }
				if code != ExitIncomplete || json.Unmarshal(raw, &doc) != nil || doc.Result.Counts.Pending != 1 || doc.Result.Counts.Resolved != 0 {
					t.Errorf("handoff drift: %d %.800s", code, raw)
				}
				for _, r := range doc.Result.Rows {
					if r.Kind == "finding" && (r.Verification != "policy_changed" || r.Explanation != "scope_changed") {
						t.Errorf("handoff receipt: %+v", r)
					}
				}
			}
			code, raw := f.command(t, "recheck", "--offline", "--snapshot", second.ID, "--report", path)
			var got struct{ Result []remediate.RecheckReceipt }
			if code != ExitIncomplete || json.Unmarshal(raw, &got) != nil || len(got.Result) != 1 || got.Result[0].State != "policy_changed" || got.Result[0].Reason != "scope_changed" {
				t.Errorf("bulk recheck: %d %.850s", code, raw)
			}
		})
	}
}
