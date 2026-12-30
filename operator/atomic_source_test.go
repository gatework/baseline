package operator

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/gatework/netops/v2/assess"

	app "github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
)

func TestPinnedAssessmentDialectConflict(t *testing.T) {
	req := configRequest(t, "backup/LAB2-LEF01-192.0.2.21.txt")
	req.Member.Device.Platform, req.Member.Device.Vendor = "cisco_ios", "cisco_nxos"
	req.Member.Receipt.Device = req.Member.Device
	req.DeviceKey = req.Member.Receipt.DeviceKey()
	out := &req.Member.Capture.Outputs[0]
	out.Raw = "hostname fixture\ninterface Ethernet1/1\n switchport mode access\n"
	req.Member.Receipt.Dimensions[0].Commands[0].Digest = out.Digest()
	saveConfig(t, &req)
	assertInterfaceGap(t, req, "Eth1/1", "conflicting_dialect")

	home := os.Getenv("HOME")
	cfg, err := app.Load(t.Context(), "", home)
	if err != nil {
		t.Fatal(err)
	}
	r := assessmentRun{cfg: cfg, layout: bootstrap.Env{App: app.Name, Home: home, Environ: bootstrap.Environ(os.Environ())}}
	r.Environment, r.Batch, r.Device = req.Ref.Environment, req.Ref.ID, req.DeviceKey
	r.members, _ = device.New([]device.Device{req.Member.Device})
	ids := []assess.RuleID{"clock.timezone"}
	if err := r.withEngine(t.Context(), req.Member.Device, ids, func(context.Context, *app.App) error { t.Fatal("unexpected read"); return nil }); !errors.Is(err, errMissingEvidence) {
		t.Fatalf("conflicting dialect error %v", err)
	}
	// A configured mapping can legitimately reconcile the two inventory keys.
	r.cfg.Vendors = map[string]string{"cisco_nxos": "ios"}
	err = r.withEngine(t.Context(), req.Member.Device, ids, func(ctx context.Context, engine *app.App) error {
		x, err := engine.Runner.Extract(ctx, device.Selector{})
		if err != nil || len(x) != 1 || x[0].Vendor != "ios" || x[0].Extraction.Posture == nil ||
			len(x[0].Extraction.Posture.Interfaces) != 1 || x[0].Extraction.Posture.Interfaces[0].Shutdown {
			t.Fatalf("configured mapping did not resolve to IOS defaults %v", err)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestMissingCollectionRemainsUnavailable(t *testing.T) {
	t.Parallel()
	r, _ := atomicSnapshot(t, 1)
	r.Snapshot, r.Batch = "", "missing"
	r.layout = bootstrap.Env{App: app.Name, Home: t.TempDir()}
	for _, rule := range []string{"", "nac.ports", "clock.timezone"} {
		r.Rule = rule
		if err := r.evaluate(t.Context()); !errors.Is(err, errMissingEvidence) {
			t.Errorf("missing collection, rule %q: %v", rule, err)
		}
	}
}
