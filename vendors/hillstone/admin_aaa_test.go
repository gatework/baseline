package hillstone_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/vendors/hillstone"
)

func TestAdminAAAResolution(t *testing.T) {
	t.Parallel()
	const tacacs = "aaa-server EXAMPLEONLY type tacacs+\n  host 192.0.2.1\nexit\n"
	const radius = "aaa-server EXAMPLEONLY type radius\n  host 192.0.2.2\nexit\n"
	const auth = "admin authorization-mode aaa-server EXAMPLEONLY\n"
	for _, tt := range []struct {
		name, text, login string
		line              int
	}{
		{"implicit local", tacacs, "local", 0},
		{"valid forward reference", auth + tacacs, "tacacs:EXAMPLEONLY > local", 1},
		{"short reference", radius + "admin auth-server EXAMPLEONLY\n", "radius:EXAMPLEONLY > local", 4},
		{"unknown reference", auth, "", 1},
		{"ambiguous reference", tacacs + radius + auth, "", 7},
		{"missing name", tacacs + "admin authorization-mode aaa-server\n", "", 4},
		{"missing short name", "admin auth-server\n", "", 1},
		{"extra target", tacacs + "admin auth-server bad EXAMPLEONLY\n", "", 4},
		{"empty group", auth + "aaa-server EXAMPLEONLY type radius\n  secret EXAMPLEONLY\nexit\n", "", 1},
		{"conflicting bindings", tacacs + auth + "admin auth-server other\n", "", 5},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			x := hillstone.New()
			doc, err := config.Parse(t.Context(), tt.text, x.Dialect(), parse.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			ex, err := x.Extract(t.Context(), device.Device{ID: "fw"}, doc)
			if err != nil {
				t.Fatal(err)
			}
			set, _ := ex.Posture.AAA.Management("")
			if tt.login != "" {
				if set.Login.String() != tt.login || set.Line != tt.line || !ex.Coverage.Complete(baseline.FacetManagementPaths) {
					t.Fatalf("unexpected admin login %+v, issues %+v", set, ex.Issues)
				}
				return
			}
			if len(set.Login) != 0 || ex.Coverage.Status(baseline.FacetManagementPaths) != evidence.StatusPartial {
				t.Fatalf("unresolved reference implies a login method: %+v", set)
			}
			issues, err := json.Marshal(ex.Issues)
			if err != nil || strings.Contains(string(issues), "EXAMPLEONLY") {
				t.Fatalf("unsafe diagnostic: %v", err)
			}
			for _, issue := range ex.Issues {
				if issue.Source != nil && issue.Source.Line == tt.line {
					return
				}
			}
			t.Fatalf("no issue for line %d: %+v", tt.line, ex.Issues)
		})
	}
}
