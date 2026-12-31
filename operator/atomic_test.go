package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/backup"
)

func TestAtomicCatalog(t *testing.T) {
	t.Parallel()
	for _, catalog := range [][]op.Operation{AtomicOperations(), AtomicOperationsForEnvironment("lab", t.TempDir())} {
		if len(catalog) != 20 {
			t.Fatalf("tools %d", len(catalog))
		}
		reg, err := op.NewRegistry(catalog)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(catalog, func(i op.Operation) bool {
			grant, bound := i.ManagedAccess()
			return i.ID == "baseline.review" && i.Effect == "read" && grant == "sensitive_read" && bound == "environment"
		}) {
			t.Fatal("baseline review must require full sensitive access")
		}
		for _, item := range catalog {
			permission, scope := item.ManagedAccess()
			if permission == "" || scope == "" || item.Effect != "read" && item.ID != "baseline.refresh.one" {
				t.Fatal(item.ID, permission, scope)
			}
			if err := reg.ValidateArguments(item.ID, fields{"all": true}); err == nil {
				t.Fatal("accepted fleet", item.ID)
			}
		}
		key := strings.Repeat("a", 64)
		if _, err := reg.Call(t.Context(), "baseline.refresh.one", fields{"device_key": key}, nil); !errors.Is(err, op.ErrDenied) {
			t.Fatalf("ungranted refresh %v", err)
		}
		for _, args := range []fields{{"select": []string{"id=sw"}}, {"device_key": key, "dimension": []string{"configuration"}}, {"device_key": key, "all": true}, {"device_key": "*"}} {
			if err := reg.ValidateArguments("baseline.refresh.one", args); err == nil {
				t.Fatalf("unexpected input %v", args)
			}
		}
		for _, args := range []fields{{}, {"device_key": key}, {"report": "../outside"}, {"device_key": key, "collection_id": "a", "snapshot_id": key}, {"collection_id": "a"}, {"report": "fixture", "limit": 101}} {
			if err := reg.ValidateArguments("baseline.findings", args); err == nil {
				t.Fatalf("invalid scope %v", args)
			}
		}
	}
}

func TestAtomicBatchAndContinuation(t *testing.T) {
	req := configRequest(t, "backup/LAB1-10-SW01-192.0.2.11.txt")
	req.Member.Device.Name = "switch"
	req.Member.Receipt.Device = req.Member.Device
	req.Member.Receipt.Identity = cache.IdentityMatched
	req.Member.Receipt.Dimensions[0].Identity = cache.IdentityMatched
	req.Member.Receipt.Dimensions[0].Commands[0].Identity = cache.IdentityMatched
	req.Member.Capture.Outputs[0].Identity = cache.IdentityMatched
	req.Member.Receipt.Dimensions[0].Commands[0].CollectionID = "synthetic-session"
	req.Member.Capture.Outputs[0].CollectionID = "synthetic-session"
	at := time.Now().UTC().Add(-time.Minute)
	req.Member.Capture.Outputs[0].RecordedAt = at
	req.Member.Receipt.Dimensions[0].ObservedAt = at
	req.Member.Receipt.Dimensions[0].Commands[0].ObservedAt = at
	saveConfig(t, &req)
	dir := filepath.Join(os.Getenv("GATEWORK_CONFIG_HOME"), "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for file, text := range map[string]string{"lab.yml": "inventory: devices.yml\n", "devices.yml": "devices:\n - {id: switch, name: switch, mgmt: 192.0.2.11, platform: h3c, labels: {account: fixture-account}}\n"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	reg, err := op.NewRegistry(AtomicOperationsForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	first, err := reg.Call(t.Context(), "baseline.rules", fields{"limit": 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := op.NewRegistry(AtomicOperations())
	if err != nil {
		t.Fatal(err)
	}
	rev := first["result"].(page[ruleRow]).Revision
	if _, err := client.Call(t.Context(), "baseline.rules", fields{"environment": "lab", "offset": 1, "revision": rev}, nil); err != nil {
		t.Fatalf("continuation across equivalent environment bindings: %v", err)
	}
	args := fields{"collection_id": req.Ref.ID, "device_key": req.DeviceKey, "limit": 1}
	doc, err := reg.Call(t.Context(), "baseline.findings", args, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := doc["result"].(page[riskRow])
	if !ok || len(p.Rows) != 1 || p.Next != 1 || p.Summary.Open == 0 {
		t.Fatalf("unexpected projection: %v", doc)
	}
	checkPatrolDrill(t, reg, req.Path, req.Ref.ID, req.DeviceKey)
	next := maps.Clone(args)
	next["offset"], next["revision"] = p.Next, p.Revision
	if _, err := reg.Call(t.Context(), "baseline.findings", next, nil); err != nil {
		t.Fatal(err)
	}
	next["revision"] = strings.Repeat("a", 64)
	if _, err := reg.Call(t.Context(), "baseline.findings", next, nil); !errors.Is(err, op.ErrArguments) {
		t.Fatalf("changed revision: %v", err)
	}
	delete(next, "revision")
	if _, err := reg.Call(t.Context(), "baseline.findings", next, nil); !errors.Is(err, op.ErrArguments) {
		t.Fatal("missing revision")
	}
	args["finding_id"] = p.Rows[0].Finding
	doc, err = reg.Call(t.Context(), "baseline.diagnose", args, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(doc)
	if err != nil || len(data) > 65536 {
		t.Fatalf("wire result %d %v", len(data), err)
	}
	for _, marker := range []string{"EXAMPLEONLY", "fixture-account", "snmp-agent", "running-config", "198.51.100.1", "GigabitEthernet"} {
		if bytes.Contains(data, []byte(marker)) {
			t.Fatalf("leaked %s", marker)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := reg.Call(ctx, "baseline.diagnose", args, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestAtomicRankingProjection(t *testing.T) {
	t.Parallel()
	const private = "private-configuration-marker"
	src := report.Source{TimeBasis: report.TimeObservation, Origin: cache.SourceStored, Snapshot: evidence.DigestString("s"), Status: backup.StatusAvailable, Digest: evidence.DigestString("config"), CapturedAt: time.Unix(42, 0), File: private}
	d := report.Device{Device: device.Device{ID: private}, Source: src}
	r := assessmentRun{Environment: "lab"}
	for i, id := range []assess.RuleID{"clock.timezone", "service.telnet", private} {
		severity := assess.SeverityHigh
		if i == 0 {
			severity = assess.SeverityLow
		}
		r.current.Checks = append(r.current.Checks, report.Check{ID: id, Title: private, Severity: severity})
		d.Rules = append(d.Rules, assess.RuleOutcome{Rule: id, State: assess.RuleRan})
		result := report.Result{Finding: assess.Finding{Rule: id, Subject: assess.NewSubject("device", private), Detail: private, Actual: private, Expected: private, Title: private, Evidence: []evidence.SourceRef{{Command: private, Line: 13}}}}
		if i == 1 {
			result.Waiver = &report.Waiver{Reason: private}
		}
		d.Results = append(d.Results, result)
	}
	r.current.Devices = []report.Device{d}
	v, err := r.project(t.Context(), "findings")
	if err != nil || len(v.risks) != 3 || v.Open != 2 || v.Waived != 1 || !strings.HasPrefix(v.risks[0].Rule, privatePrefix) || v.risks[1].Open || v.risks[2].Severity != "low" {
		t.Fatal(v, err)
	}
	r.Finding = v.risks[0].Finding
	d.Results[2].Finding.Evidence[0].Line = 42
	v, err = r.project(t.Context(), "diagnose")
	if err != nil || len(v.detail) != 1 || !slices.Equal(v.detail[0].Lines, []int{42}) {
		t.Fatal(v, err)
	}
	data, err := json.Marshal(v.detail)
	if err != nil || bytes.Contains(data, []byte(private)) {
		t.Fatal("unreviewed data in diagnosis", err)
	}
	r.Environment = "other"
	if _, err := r.project(t.Context(), "diagnose"); !errors.Is(err, op.ErrArguments) {
		t.Fatal("cross-environment finding reused")
	}
}

func TestAtomicBudgetAndRevision(t *testing.T) {
	t.Parallel()
	r := assessmentRun{}
	r.Limit, r.Report = 100, "local-name"
	rows := make([]riskRow, 100)
	for i := range rows {
		rows[i] = riskRow{Object: strings.Repeat("x", 1000)}
	}
	doc, err := renderPage(t.Context(), "baseline.findings", &r, totals{Open: 100, Gaps: 1}, rows, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := doc["result"].(page[riskRow])
	if !ok || p.Next == 0 || p.Next != len(p.Rows) || doc["status"] != "partial" {
		t.Fatalf("page %v", p.Next)
	}
	data, err := json.Marshal(doc)
	if err != nil || len(data) > 65536 || bytes.Contains(data, []byte(r.Report)) {
		t.Fatal("result budget or path disclosure")
	}
	r.Revision, r.Offset = p.Revision, p.Next
	r.reportDigest = evidence.DigestString("changed")
	if _, err := renderPage(t.Context(), "baseline.findings", &r, totals{Open: 100, Gaps: 1}, rows, nil); !errors.Is(err, op.ErrArguments) {
		t.Fatal("accepted modified report")
	}
}

func TestAtomicMeasurementsOnlyAcceptCanonicalData(t *testing.T) {
	t.Parallel()
	f := assess.Finding{Rule: "clock.timezone", Actual: "+07:00", Expected: "+08:00"}
	got := issues.Measurement(f)
	if got == nil || got.Expected != f.Expected || got.Observed != f.Actual {
		t.Fatal(got)
	}
	f.Actual = "private raw line"
	if got := issues.Measurement(f); got != nil {
		t.Fatal("raw measurement admitted")
	}
	f.Rule = "custom.service"
	if got := issues.Measurement(f); got != nil {
		t.Fatal("unreviewed rule")
	}
}

func TestRecheckSummaryUsesOnlyReceipts(t *testing.T) {
	t.Parallel()
	rows := []verification{
		{State: "still_open"}, {State: "waived"}, {State: "config_resolved"},
		{State: "insufficient_evidence"}, {State: "policy_changed"},
	}
	if got := receiptSummary(rows); got != (totals{Devices: 1, Open: 1, Waived: 1, Gaps: 2}) {
		t.Fatalf("summary includes unrelated devices or outcomes: %+v", got)
	}
}

func TestReportLinksDistinguishRecordedFromVerified(t *testing.T) {
	t.Parallel()
	d := report.Device{Source: report.Source{TimeBasis: report.TimeObservation, Origin: cache.SourceStored, Snapshot: evidence.DigestString("s"), Status: backup.StatusAvailable, Digest: evidence.DigestString("c"), CapturedAt: time.Unix(42, 0)}}
	r := assessmentRun{Report: "audit", current: report.Report{Devices: []report.Device{d}}, at: time.Unix(43, 0)}
	if link := r.refs()[0]; !link.ReportOnly || link.Verified || link.TimeBasis != report.TimeObservation {
		t.Fatal(link)
	}
	r.Report = ""
	r.Snapshot = string(d.Source.Snapshot)
	if link := r.refs()[0]; link.ReportOnly || !link.Verified {
		t.Fatal(link)
	}
}

func TestMissingPrimaryReasonIsRuleSpecific(t *testing.T) {
	t.Parallel()
	for _, fn := range []string{"shared", "authentication", "authorization", "accounting"} {
		part := report.Deviation{Deviation: "function=" + fn}
		if got := issues.ReasonCode("aaa.server_rank", part); got != "primary_missing" {
			t.Fatalf("%s: %s", fn, got)
		}
		if got := issues.ReasonCode("aaa.login_fallback", part); got == "primary_missing" {
			t.Fatalf("rank reason leaked: %s", fn)
		}
	}
}

func checkPatrolDrill(t *testing.T, reg *op.Registry, path, batch, key string) {
	t.Helper()
	r, err := ReadPatrol(t.Context(), patrol.Query{Environment: "lab", Path: path, After: batch, Now: time.Now(), Assistant: true})
	if err != nil || r.After != batch {
		t.Fatalf("patrol assessment %v gaps %v", err, r.Gaps)
	}
	for _, i := range r.Items {
		if i.PatrolRef == "" {
			continue
		}
		if i.Subject != i.ObjectKey || i.DeviceKey != key {
			t.Fatal("unmasked or mismatched object")
		}
		input := fields{"device_key": key, "rule": i.Rule, "collection_id": batch, "patrol_ref": i.PatrolRef}
		doc, err := reg.Call(t.Context(), i.Next, input, nil)
		if err != nil {
			t.Fatalf("%s: %v", i.Rule, err)
		}
		p, ok := doc["result"].(page[riskRow])
		if !ok || len(p.Rows) == 0 || p.Rows[0].Object != i.ObjectKey {
			t.Fatalf("drill %s did not reach patrol object: %v", i.Rule, doc)
		}
		input["patrol_ref"] = strings.Repeat("b", 64)
		doc, err = reg.Call(t.Context(), i.Next, input, nil)
		p, ok = doc["result"].(page[riskRow])
		if err != nil || !ok || p.Total != 0 || doc["status"] != "partial" {
			t.Fatalf("unmatched patrol: %v %v", err, doc)
		}
		return
	}
	t.Fatalf("no actionable fail among %v, gaps %v", r.CheckCounts, r.Gaps)
}
