package workflow_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
)

type countedSource struct{ calls atomic.Int64 }

func (c *countedSource) Scan(ctx context.Context) (workflow.Scan, error) {
	scan, err := fakeSource{"a": "telnet server enable", "b": "telnet server enable"}.Scan(ctx)
	for i := range scan.Targets {
		read := scan.Targets[i].Read
		scan.Targets[i].Read = func(ctx context.Context) (string, report.Source, error) {
			c.calls.Add(1)
			return read(ctx)
		}
	}
	return scan, err
}

func TestComparePoliciesOneObservation(t *testing.T) {
	t.Parallel()
	source := new(countedSource)
	catalog, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	makeRunner := func(raw string) *workflow.Runner {
		p, e := policy.Decode([]byte(raw))
		if e != nil {
			t.Fatal(e)
		}
		r, e := workflow.New(source, fakeVendors{}, p, catalog, workflow.Options{})
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	formal := makeRunner("layers: []")
	trial := makeRunner(`
layers: []
waivers:
  - {id: rollout, checks: [service.telnet], reason: r, owner: o, expires: 2025-01-01}
`)
	selection, err := formal.Select(t.Context(), device.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	pair := workflow.PolicyPair{Formal: formal, Trial: trial, At: time.Date(2025, 1, 1, 23, 59, 59, 0, time.UTC), IDs: []assess.RuleID{"service.telnet"}}
	rows, err := workflow.ComparePolicies(t.Context(), selection, pair, func(a, b workflow.PolicyResult) bool {
		return a.Device.Source.Digest.Valid() && a.Device.Source.Digest == b.Device.Source.Digest &&
			a.Device.Status("service.telnet") == report.StatusFail && b.Device.Status("service.telnet") == report.StatusWaived
	})
	if err != nil || len(rows) != 2 || !rows[0] || !rows[1] || source.calls.Load() != 2 {
		t.Fatalf("result %v reads %d err %v", rows, source.calls.Load(), err)
	}
}
