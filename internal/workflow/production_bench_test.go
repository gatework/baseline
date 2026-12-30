package workflow_test

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/survey"
	"github.com/gatework/baseline/vendors"
)

type offlineFleet []workflow.Target

func (f offlineFleet) Scan(context.Context) (workflow.Scan, error) {
	return workflow.Scan{Targets: f}, nil
}

// Exercise the production parser and rule engine with reciprocal links on port
// 48. Only inventory discovery and device I/O are outside the measured path.
func newOfflineFleet(n int) offlineFleet {
	rows := make(offlineFleet, n)
	for i := range rows {
		d := device.Device{Name: fmt.Sprintf("LAB-SW%04d", i), Mgmt: netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", i+1)), Platform: "h3c", Vendor: "h3c"}.Normalize()
		src := report.Source{Status: backup.StatusAvailable, CapturedAt: time.Unix(1000, 0).UTC(), TimeBasis: report.TimeObservation, Origin: cache.SourceStored, Identity: cache.IdentityMatched, BatchID: "lab"}
		var buf strings.Builder
		fmt.Fprintf(&buf, "#\n version 7.1.070, Release 6351P06\n#\n sysname %s\n#\n ntp-service unicast-server 192.0.2.11\n#\n", d.Name)
		for port := 1; port <= 48; port++ {
			fmt.Fprintf(&buf, "interface GigabitEthernet1/0/%d\n", port)
			if port == 48 {
				fmt.Fprintf(&buf, " description to LAB-SW%04d GE1/0/48\n port link-type trunk\n#\n", i^1)
			} else {
				buf.WriteString(" port link-type access\n port access vlan 10\n stp edged-port\n#\n")
			}
		}
		buf.WriteString("return\n")
		text := buf.String()
		src.Bytes = int64(len(text))
		rows[i] = workflow.Target{Device: d, Source: src, Read: func(context.Context) (string, report.Source, error) { return text, src, nil }}
	}
	return rows
}

func BenchmarkProductionFleet(b *testing.B) {
	catalog, err := check.New()
	if err != nil {
		b.Fatal(err)
	}
	pol, err := policy.Decode([]byte("layers: [{name: standard, checks: {ntp.servers: {params: {order: any}}}}]"))
	if err != nil {
		b.Fatal(err)
	}
	for _, n := range []int{200, 1000} {
		r, err := workflow.New(newOfflineFleet(n), vendors.New(nil), pol, catalog, workflow.Options{Workers: 3, ValidateParams: check.ValidateParams, SensitiveParam: check.SensitiveParam, ObservedRules: survey.ObservedRules, WiredAccess: check.WiredAccess})
		if err != nil {
			b.Fatal(err)
		}
		for _, tc := range []struct {
			name string
			ids  []assess.RuleID
		}{
			{"topology", []assess.RuleID{"iface.edge", "iface.vlan1"}},
			{"scoped", []assess.RuleID{"clock.timezone", "ntp.servers"}},
		} {
			b.Run(fmt.Sprintf("%s/%d", tc.name, n), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					rep, err := r.CheckRules(b.Context(), device.Selector{}, tc.ids, batch.Events[report.Device]{})
					if err != nil || len(rep.Devices) != n {
						b.Fatal(err)
					}
					for _, d := range rep.Devices {
						if d.Error != "" || len(d.Rules) != 2 || d.Rules[0].State != assess.RuleRan || d.Rules[1].State != assess.RuleRan || tc.name == "topology" && len(d.PeerCollections) != 1 {
							b.Fatalf("device %s: %s, rules %+v, peers %v, wired %v", d.Device.Name, d.Error, d.Rules, d.PeerCollections, d.Wired)
						}
					}
				}
			})
		}
	}
}
