package workflow_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
)

func TestProposedCommunityUsesCurrentScopedPolicy(t *testing.T) {
	const text = `
layers:
  - name: office
    scope: [site=LAB]
    checks:
      snmp.default_community: {params: {forbidden: [EXAMPLEONLY]}}
  - name: lab-audit-disabled
    scope: [site=LAB2]
    disable: [snmp.default_community]
`
	p, err := policy.Decode([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	cat, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	r, err := workflow.New(nil, nil, p, cat, workflow.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		site, value string
		reject      bool
	}{
		{"LAB", "ExampleOnly", true}, {"LAB", "Example-Allowed-V2", false},
		{"LAB2", "PUBLIC", true}, {"LAB2", "ExampleOnly", false},
	} {
		d := device.Device{ID: "office", Mgmt: netip.MustParseAddr("192.0.2.11"), Site: tc.site}
		err := r.CheckProposedCommunity(t.Context(), d, secret.New(tc.value))
		if (err != nil) != tc.reject || (err != nil && strings.Contains(err.Error(), tc.value)) {
			t.Fatalf("credential policy result differs for scope %s", tc.site)
		}
	}
}
