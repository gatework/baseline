package operator

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/store/environment"
)

func configRequest(t *testing.T, fixture string) replay.Request {
	t.Helper()
	d := device.Device{ID: "switch", Mgmt: netip.MustParseAddr("192.0.2.11"), Platform: "h3c", Labels: map[string]string{"account": "fixture-account"}}
	raw, err := os.ReadFile(filepath.Join("..", "testdata", fixture))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC)
	o := capture.Output{Command: "running-config", Raw: string(raw), RecordedAt: now}
	cmd := cache.CommandReceipt{Command: o.Command, Digest: o.Digest(), ObservedAt: now, Source: cache.SourceCollected}
	dim := cache.DimensionReceipt{Dimension: "configuration", ObservedAt: now, Source: cache.SourceCollected, Status: evidence.StatusComplete, Commands: []cache.CommandReceipt{cmd}}
	r := cache.Receipt{Device: d, Source: cache.SourceCollected, Dimensions: []cache.DimensionReceipt{dim}, Stored: true}
	m := environment.Member{Device: d, Receipt: r, Capture: capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{o}}}
	return replay.Request{DeviceKey: r.DeviceKey(), Member: m, Limit: 12, Ref: environment.CollectionRef{Environment: "lab", Module: "baseline", ID: "baseline-lab"}}
}

func saveConfig(t *testing.T, req *replay.Request) string {
	t.Helper()
	root := replaytest.Publish(t, *req)
	path, err := environment.Path(root, req.Ref.Environment)
	if err != nil {
		t.Fatal(err)
	}
	req.Path = path
	return root
}

func TestModelReplaysOnlySavedCompliance(t *testing.T) {
	req := configRequest(t, "backup/LAB1-10-SW01-192.0.2.11.txt")
	root := saveConfig(t, &req)
	req.Table = "compliance"
	p, err := baselineModel(t.Context(), req)
	if err != nil || p.Total != 0 || len(p.Gaps) != 1 || p.Gaps[0] != "not_assessed" {
		t.Fatal("raw backup became a passing check", p, err)
	}
	obs := environment.ObservationID(req.Ref.ID, req.DeviceKey, 0)
	row := assess.Observation{DeviceKey: req.DeviceKey, ObservationID: obs, ObservedAt: req.Member.Capture.Outputs[0].RecordedAt, Policy: "fixture-policy", Rule: "nac.ports", Subject: "fixture-account", Status: "fail", Severity: "high"}
	custom := row
	custom.Rule = "fixture-sensitive-rule"
	if err := environment.PublishOutcomes(t.Context(), root, "lab", req.Ref.ID, []assess.Observation{row, custom}); err != nil {
		t.Fatal(err)
	}
	opaque, err := exportedRule(custom.Rule)
	if err != nil {
		t.Fatal(err)
	}
	model, err := atomicModel(t.Context(), req)
	if err != nil || len(model.Rows) < 1 || model.Rows[0].Compliance.Rule != opaque {
		t.Fatal("atomic replay lost private rule identity", err)
	}
	for _, bound := range []bool{false, true} {
		items := Operations()
		if bound {
			items = OperationsForEnvironment("lab", t.TempDir())
		}
		reg, err := op.NewRegistry(items)
		if err != nil {
			t.Fatal(err)
		}
		read := func(table string, offset int) baselineRow {
			t.Helper()
			args := map[string]any{"collection_id": req.Ref.ID, "device_key": req.DeviceKey, "limit": 1, "offset": offset, "table": table}
			if !bound {
				args["environment"] = "lab"
			}
			doc, err := reg.Call(t.Context(), "baseline.model", args, nil)
			if err != nil {
				t.Fatalf("%s schema: %v", table, err)
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			for _, private := range []string{"EXAMPLEONLY", "admin", "snmp-agent", "fixture-account", "fixture-policy", "fixture-sensitive", "running-config", "GigabitEthernet", "sysname", "198.51.100.1"} {
				if strings.Contains(string(raw), private) {
					t.Fatalf("%s disclosed %q", table, private)
				}
			}
			var result struct{ Result struct{ Rows []baselineRow } }
			if err := json.Unmarshal(raw, &result); err != nil || len(result.Result.Rows) != 1 {
				t.Fatalf("%s: %s err=%v", table, raw, err)
			}
			got := result.Result.Rows[0]
			if got.ObservationID != obs || !got.ObservedAt.Equal(row.ObservedAt) {
				t.Fatalf("wrong evidence: %+v", got)
			}
			return got
		}
		nac := read("nac", 0).NAC
		if nac == nil || nac.Dot1X == nil || !*nac.Dot1X || !nac.MACAuth || read("interfaces", 0).Interface.Line == read("interfaces", 1).Interface.Line ||
			read("services", 0).Service.State != "enabled" || read("coverage", 0).Facet != "aaa" {
			t.Fatal("missing configuration facts")
		}
		binding := read("bindings", 0).Binding
		if binding == nil || binding.InterfaceLine == 0 || binding.InterfaceLine != read("interfaces", 0).Interface.Line {
			t.Fatal("binding detached from interface", binding)
		}
		if read("compliance", 0).Compliance.Rule != "custom" || read("compliance", 1).Compliance.Verdict != "fail" {
			t.Fatal("lost saved compliance")
		}
	}
}

func TestModelWLANActivationHasSeparateLineEvidence(t *testing.T) {
	t.Parallel()
	req := configRequest(t, "comware-wlan.txt")
	req.Table = "bindings"
	page, err := baselineModel(t.Context(), req)
	if err != nil || len(page.Rows) != 2 {
		t.Fatalf("bindings %+v %v", page, err)
	}
	b := page.Rows[0].Binding
	if b.Kind != "wlan" || b.Method != "mac" || !b.DomainConfigured || b.Line != 6 || b.EnableLine != 7 || b.BindingLine != 25 {
		t.Fatal(b)
	}
}

func TestModelRejectsInvalidConfigurationEvidence(t *testing.T) {
	t.Parallel()
	sample := configRequest(t, "comware-wlan.txt")
	sample.Table = "nac"
	replaytest.EvidenceFailures(t, sample, "configuration", baselineModel)
	for _, name := range []string{"partial", "wrong_vendor", "member_source", "fallback", "invalid_utf8", "not_stored", "identity_conflict"} {
		req := configRequest(t, "comware-wlan.txt")
		req.Table = "nac"
		r := &req.Member.Receipt
		switch name {
		case "identity_conflict":
			r.Identity = cache.IdentityMismatch
			r.Dimensions[0].Identity = cache.IdentityMismatch
			r.Dimensions[0].Commands[0].Identity = cache.IdentityMismatch
			req.Member.Capture.Outputs[0].Identity = cache.IdentityMismatch
			if ConfigurationReceipt(*r, req.Member.Capture.Outputs[0].RecordedAt) {
				t.Fatal("joint diagnosis would trust a conflicting controller")
			}
		case "not_stored":
			r.Stored = false
		case "partial":
			r.Dimensions[0].Status = evidence.StatusPartial
		case "member_source":
			r.Source = cache.SourceStored
		case "fallback":
			r.Source = cache.SourceFallback
			r.Dimensions[0].Source = cache.SourceFallback
			r.Dimensions[0].Commands[0].Source = cache.SourceFallback
		case "invalid_utf8":
			req.Member.Capture.Outputs[0].Raw = "\xff"
			r.Dimensions[0].Commands[0].Digest = req.Member.Capture.Outputs[0].Digest()
		case "wrong_vendor":
			req.Member.Device.Vendor = "cisco_ios"
		}
		page, err := baselineModel(t.Context(), req)
		if err != nil || len(page.Gaps) == 0 || len(page.Rows) != 0 {
			t.Fatalf("%s supplied positive facts: %+v, %v", name, page, err)
		}
	}
}

func TestModelAssessmentEvidenceMustMatch(t *testing.T) {
	for _, name := range []string{"wrong_time", "no_observation", "invalid_status", "invalid_severity"} {
		t.Run(name, func(t *testing.T) {
			req := configRequest(t, "comware-wlan.txt")
			root := saveConfig(t, &req)
			req.Table = "compliance"
			good := assess.Observation{DeviceKey: req.DeviceKey, ObservationID: environment.ObservationID(req.Ref.ID, req.DeviceKey, 0), ObservedAt: req.Member.Capture.Outputs[0].RecordedAt, Policy: "p", Rule: "nac.ports", Subject: "device", Status: "pass", Severity: "high"}
			bad := good
			bad.Subject = "interface"
			switch name {
			case "wrong_time":
				bad.ObservedAt = bad.ObservedAt.Add(time.Minute)
			case "no_observation":
				bad.ObservationID = ""
			case "invalid_status":
				bad.Status = "private"
			case "invalid_severity":
				bad.Severity = "private"
			}
			if err := environment.PublishOutcomes(t.Context(), root, "lab", req.Ref.ID, []assess.Observation{good, bad}); err != nil {
				t.Fatal(err)
			}
			page, err := baselineModel(t.Context(), req)
			if err != nil || len(page.Rows) != 0 || len(page.Gaps) != 1 {
				t.Fatalf("released untrusted verdicts: %+v, %v", page, err)
			}
		})
	}
}

func TestModelManagedScope(t *testing.T) {
	req := configRequest(t, "comware-wlan.txt")
	replaytest.Publish(t, req)
	bound := OperationsForEnvironment("lab", t.TempDir())
	replaytest.Catalog(t, Operations(), bound, 45)
	reg, err := op.NewRegistry(bound)
	if err != nil {
		t.Fatal(err)
	}
	replaytest.Access(t, reg, "baseline", "sensitive_read")
	replaytest.Isolation(t, reg, req)
	args := replaytest.Discover(t, reg, req, "fixture-account")
	for table, want := range map[string]string{"": "ok", "bindings": "ok", "compliance": "partial"} {
		if table != "" {
			args["table"] = table
		} else {
			delete(args, "table")
		}
		doc, err := reg.Call(t.Context(), "baseline.model", args, nil)
		if err != nil || doc["status"] != want {
			t.Fatalf("%s: %v %v", table, doc, err)
		}
	}
	t.Logf("collection_id=%s device_key=%s observation_id=%s", req.Ref.ID, req.DeviceKey, environment.ObservationID(req.Ref.ID, req.DeviceKey, 0))
}

func TestModelUnsupportedFacet(t *testing.T) {
	t.Parallel()
	req := configRequest(t, "backup/LAB2-FW01-192.0.2.31.txt")
	req.Member.Device.Platform = "panos"
	req.Member.Receipt.Device = req.Member.Device
	req.DeviceKey = req.Member.Receipt.DeviceKey()
	req.Table = "nac"
	page, err := baselineModel(t.Context(), req)
	if err != nil || len(page.Gaps) != 1 || page.Gaps[0] != "facet_unsupported" || len(page.Rows) != 0 {
		t.Fatalf("invented unsupported NAC facts: %+v %v", page, err)
	}
}
