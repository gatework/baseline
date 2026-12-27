package workflow_test

import (
	"fmt"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
)

// Use one documentation subnet and reciprocal links, including cross-worker
// dependencies. No device dialer is available to a benchmark.
func BenchmarkFleet(b *testing.B) {
	st := &topologySource{}
	for i := range 200 {
		st.rows = append(st.rows, &topologyDevice{name: fmt.Sprintf("LAB-SW%03d", i), role: baseline.WiredSwitch,
			ports: []baseline.Interface{{Name: "Ethernet1/1", Kind: baseline.InterfacePhysical, Mode: baseline.PortTrunk, Line: 4, DescriptionLine: 5, Description: fmt.Sprintf("to LAB-SW%03d Eth1/1", i^1)}}})
	}
	catalog, err := check.New()
	if err != nil {
		b.Fatal(err)
	}
	pol, err := policy.Decode([]byte("layers: [{name: standard, checks: {ntp.servers: {params: {order: any}}}}]"))
	if err != nil {
		b.Fatal(err)
	}
	r, err := workflow.New(st, st, pol, catalog, workflow.Options{Workers: 4, ValidateParams: check.ValidateParams})
	if err != nil {
		b.Fatal(err)
	}
	ds, err := r.Devices(b.Context(), device.Selector{})
	if err != nil {
		b.Fatal(err)
	}
	b.Run("policies", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := r.ValidateDevices(b.Context(), ds); err != nil {
				b.Fatal(err)
			}
		}
	})
	for _, test := range []struct {
		name string
		ids  []assess.RuleID
	}{{"topology", []assess.RuleID{"iface.edge", "iface.vlan1"}}, {"all", nil}} {
		b.Run(test.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				rep, err := r.CheckRules(b.Context(), device.Selector{}, test.ids, batch.Events[report.Device]{})
				if err != nil || len(rep.Devices) != len(ds) {
					b.Fatal(err)
				}
			}
		})
	}
}
