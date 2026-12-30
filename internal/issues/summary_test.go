package issues

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
)

func TestBreakdownCountsDistinctDevicesObjectsAndWaivers(t *testing.T) {
	t.Parallel()
	groups := NewBreakdown("rule", true)
	sites := NewBreakdown("site", true)
	for i, id := range []string{"a", "b", "c"} {
		d := report.Device{Device: device.Device{ID: id, Mgmt: netip.MustParseAddr("192.0.2.1"), Site: "private-site"}}
		v := Projection{States: []RuleState{{Rule: "r", Status: report.StatusPass, Complete: true}, {Rule: "s", Status: report.StatusFail}}}
		rows := []Risk{{Device: id, Rule: "s", Object: id, Finding: id + "-s", Rank: assess.SeverityLow, Open: true}}
		if i < 2 {
			v.States[0].Status = report.StatusFail
			for _, f := range []string{"2", "1"} {
				rows = append(rows, Risk{Device: id, Rule: "r", Object: id, Finding: id + f, Rank: assess.SeverityHigh, Open: true})
			}
		} else {
			v.Gaps = []Gap{{Code: "evidence_incomplete"}}
			rows = append(rows, Risk{Device: id, Rule: "r", Object: id, Finding: "waived", Rank: assess.SeverityCritical})
		}
		groups.Add("lab", &d, v, rows)
		sites.Add("lab", &d, v, rows)
	}
	g := groups.Rows()
	if len(g) != 3 || g[0].Rule != "r" || g[0].Assessed != 3 || g[0].Affected != 2 || g[0].Open != 4 || g[0].Objects != 2 || g[0].Waived != 1 || g[0].Finding != "a1" || g[1].Rule != "s" || g[2].Gaps != 1 {
		t.Fatalf("groups: %+v", g)
	}
	s := sites.Rows()
	if len(s) != 1 || len(s[0].Key) != 64 || s[0].Objects != 3 || s[0].Open != 7 || s[0].Affected != 3 || s[0].Assessed != 3 {
		t.Fatalf("sites: %+v", s)
	}
}

func TestIncompletePassCannotRaiseCoverage(t *testing.T) {
	t.Parallel()
	var c Coverage
	d := report.Device{Device: device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.6")}}
	v := Projection{States: []RuleState{{Rule: "r", Status: report.StatusPass}}, Gaps: []Gap{{Rule: "r"}}}
	c.Count(&d, v, time.Now(), true)
	g := NewBreakdown("rule", true)
	g.Add("lab", &d, v, nil)
	if c.Passed != 0 || c.Assessed != 0 || c.Incomplete != 1 || g.Rows()[0].Assessed != 0 {
		t.Fatal(c, g.Rows())
	}
}
