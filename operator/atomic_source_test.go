package operator

import (
	"errors"
	"os"
	"testing"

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
	if _, err := r.engine(t.Context()); !errors.Is(err, errMissingEvidence) {
		t.Fatalf("conflicting dialect error %v", err)
	}
	// A configured mapping can legitimately reconcile the two inventory keys.
	r.cfg.Vendors = map[string]string{"cisco_nxos": "ios"}
	engine, err := r.engine(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	x, err := engine.Runner.Extract(t.Context(), device.Selector{})
	if err != nil || len(x) != 1 || x[0].Vendor != "ios" || x[0].Extraction.Posture == nil ||
		len(x[0].Extraction.Posture.Interfaces) != 1 || x[0].Extraction.Posture.Interfaces[0].Shutdown {
		t.Fatalf("configured mapping did not resolve to IOS defaults %v", err)
	}
}
