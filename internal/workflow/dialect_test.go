package workflow_test

import (
	"context"
	"testing"

	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/vendors"
	"github.com/gatework/netops/v2/device"
)

type conflictSource struct{}

func (conflictSource) Scan(ctx context.Context) (workflow.Scan, error) {
	out, err := fakeSource{"edge": "sysname edge"}.Scan(ctx)
	out.Targets[0].Device.Vendor = "h3c"
	out.Targets[0].Device.Platform = "cisco_ios"
	return out, err
}

func TestInventoryDialectConflict(t *testing.T) {
	t.Parallel()
	cat, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Decode([]byte("layers: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := workflow.New(conflictSource{}, vendors.New(nil), pol, cat, workflow.Options{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Check(t.Context(), device.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	if d := rep.Devices[0]; d.Source.Reason != "conflicting_dialect" || d.Error != workflow.CodeUnsupported || len(d.Results) != 0 {
		t.Errorf("unexpected dialect result %+v", d)
	}
}
