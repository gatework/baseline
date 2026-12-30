package policy_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/baseline/policy"
)

func TestRenewSingleWaiver(t *testing.T) {
	t.Parallel()
	const body = `layers: []
waivers:
 - {id: WK, scope: [site=LAB1], checks: [ntp.servers], owner: lab, reason: planned, expires: 2026-12-31}
 - {id: WD, scope: [site=LAB2], checks: [ntp.servers], owner: ops, reason: staged, expires: 2027-01-15}
 - {id: W0, scope: [site=LAB1], checks: [ntp.*], owner: lab, reason: legacy, expires: 2026-12-30}
`
	now := time.Date(2026, 12, 31, 23, 59, 59, 0, time.FixedZone("local", 8*60*60))
	ds := []device.Device{{ID: "leaf", Site: "LAB1"}}
	p, err := policy.Decode([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	before := p.ReviewWaivers(ds, now, 7)
	if len(before) != 3 || before[0].State != "expiring" || before[1].State != "unmatched" || before[2].State != "expired" {
		t.Fatalf("states: %+v", before)
	}
	renew := func(id, date, scope, rule string) ([]byte, error) {
		return policy.RenewWaiver([]byte(body), id, "admin", "new reason", date, scope, rule, now)
	}
	for _, tc := range [][4]string{
		{"WK", "2027-01-10", "site=LAB2", "ntp.servers"}, {"WK", "2027-01-10", "site=LAB1", "another"},
		{"WK", "2026-12-31", "site=LAB1", "ntp.servers"}, {"W0", "2027-01-10", "site=LAB1", "ntp.*"},
	} {
		if _, err := renew(tc[0], tc[1], tc[2], tc[3]); err == nil {
			t.Errorf("accepted %v", tc)
		}
	}
	data, err := renew("WK", "2027-01-10", "site=LAB1", "ntp.servers")
	if err != nil {
		t.Fatal(err)
	}
	next, err := policy.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	after := next.ReviewWaivers(ds, now, 7)
	if !slices.Equal(after[1:], before[1:]) || after[0].Owner != "admin" || after[0].Reason != "new reason" || after[0].State != "active" || after[0].ScopeDevices != 1 {
		t.Errorf("changed: %+v", after)
	}
	if p.AddedExceptions(next, ds, []assess.RuleID{"ntp.servers"}, now) != 1 || p.AddedExceptions(next, ds, []assess.RuleID{"clock.timezone"}, now) != 0 || p.AddedExceptions(next, nil, nil, now) != 0 {
		t.Error("exception not scoped to devices and selected rules")
	}
}
