package operator

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
)

func TestReviewOpaqueSubjectsAndPrivateRules(t *testing.T) {

	req := configRequest(t, "backup/LAB1-10-SW01-192.0.2.11.txt")
	root := saveConfig(t, &req)
	at := req.Member.Capture.Outputs[0].RecordedAt
	obs := environment.ObservationID(req.Ref.ID, req.DeviceKey, 0)
	rows := []assess.Observation{{DeviceKey: req.DeviceKey, ObservationID: obs, ObservedAt: at, Policy: "test", Rule: "fixture-sensitive-rule", Subject: "account:fixture-account", Status: "fail", Severity: "medium"}}
	if err := environment.PublishOutcomes(t.Context(), root, "lab", req.Ref.ID, rows); err != nil {
		t.Fatal(err)
	}
	q := patrol.Query{Review: true, Assistant: true, Environment: "lab", After: req.Ref.ID, Path: req.Path, Now: at.Add(time.Minute)}
	rep, err := ReadPatrol(t.Context(), q)
	if err != nil || len(rep.Items) != 1 {
		t.Fatalf("review unavailable: %v %+v", err, rep.Gaps)
	}
	raw, err := json.Marshal(rep)
	if err != nil || strings.Contains(string(raw), "fixture-") || !strings.HasPrefix(rep.Items[0].Rule, privatePrefix) || rep.Items[0].Subject != report.ObjectID("lab", req.DeviceKey, rows[0].Subject) {
		t.Fatalf("unredacted review: %s, err=%v", raw, err)
	}
	q.Review = false
	page, err := ReadPatrol(t.Context(), q)
	if err != nil || len(page.Items) != 1 || page.Items[0].Identity != rep.Items[0].Identity ||
		page.Items[0].Rule != rep.Items[0].Rule || page.Items[0].Subject != rep.Items[0].Subject {
		t.Fatalf("patrol and review have different selectors: %v", err)
	}
	raw, err = json.Marshal(page)
	if err != nil || strings.Contains(string(raw), "fixture-") {
		t.Fatal("private identifier reached patrol")
	}
}
