package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"
)

func TestFinishReportStorageFailure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		committed bool
		runErr    error
		reason    string
	}{
		{name: "replace", reason: "report_replace_failed"},
		{name: "sync", committed: true, reason: "report_sync_failed"},
		{name: "sync after interruption", committed: true, runErr: context.Canceled, reason: "report_sync_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			r := Report{Run: "original", Plan: "plan", Status: "running", Devices: map[string]*DeviceReceipt{"switch": {Persisted: true}}}
			fault := errors.New("private storage detail")
			visible := r
			calls := 0
			write := func(ctx context.Context, path string, v any) (store.Receipt, error) {
				if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil || path != "runs/original/report.json" {
					t.Fatalf("invalid final write context or path: %v, %s", ctx.Err(), path)
				}
				calls++
				if tc.committed {
					visible = v.(Report)
				}
				return store.Receipt{Committed: tc.committed}, fault
			}
			got, err := finishReport(ctx, reportPath("", r.Run), r, tc.runErr, write)
			if !errors.Is(err, fault) || tc.runErr != nil && !errors.Is(err, tc.runErr) || failure.Primary(err) != failure.CodeStorage {
				t.Fatalf("lost original errors: %v", err)
			}
			if cause, ok := errors.AsType[*failure.Error](err); !ok || cause.Reason != tc.reason {
				t.Fatalf("expected %s: %v", tc.reason, err)
			}
			if got.Status != "incomplete" || got.Failure != failure.CodeStorage || got.Run != r.Run || !got.Devices["switch"].Persisted {
				t.Fatalf("wrong failed report: %+v", got)
			}
			if tc.committed && (visible.Status != "incomplete" || calls != 2) || !tc.committed && (visible.Status != "running" || calls != 1) {
				t.Fatalf("visible status %q after %d writes", visible.Status, calls)
			}
			body, err := json.Marshal(got)
			if err != nil || strings.Contains(string(body), fault.Error()) {
				t.Fatalf("unsafe receipt: %s, %v", body, err)
			}
		})
	}
}

func TestShowNeedsFinalDeviceJournal(t *testing.T) {
	t.Parallel()
	p := oneDevicePlan()
	opt, _ := harness(t, p)
	ctx := t.Context()
	r, err := Run(ctx, p, opt)
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := Show(ctx, opt.StateDir, r.Run)
	if err != nil || confirmed.Status != "complete" {
		t.Fatalf("healthy attempt: %+v %v", confirmed, err)
	}
	// A new attempt with only the summary has no device journal of its own.
	empty, err := journal.StartAttempt(ctx, opt.StateDir, r.Plan)
	if err != nil {
		t.Fatal(err)
	}
	files, err := store.OpenExisting(opt.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	r.Run = empty.ID
	for _, status := range []string{"running", "complete"} {
		r.Status = status
		if _, err := files.WriteJSON(ctx, reportPath(files.Root(), r.Run), r); err != nil {
			t.Fatal(err)
		}
		shown, err := Show(ctx, opt.StateDir, r.Run)
		if err != nil || status == "running" && shown.Status != "running" ||
			status == "complete" && (shown.Status != "incomplete" || shown.Failure != failure.CodeUnconfirmed) {
			t.Fatalf("unexpected projection: %+v %v", shown, err)
		}
	}
}

func TestConflictingOrMissingReceiptDoesNotConfirmExecution(t *testing.T) {
	t.Parallel()
	p := oneDevicePlan()
	id := p.Devices[0].Device.ID
	ctx := t.Context()
	opt, ds := harness(t, p)
	opt.StateDir = filepath.Join(t.TempDir(), "environments", "lab", "data", "changes", "baseline")
	r, err := Run(ctx, p, opt)
	if err != nil {
		t.Fatal(err)
	}
	files, err := store.OpenExisting(opt.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.Read(ctx, filepath.Join("attempts", r.Run, "report.json"), store.DefaultLimit); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("attempts", r.Run, "devices", store.Name(id)+".json")
	d := r.Devices[id]
	d.Stages = append(d.Stages, d.Stages[0])
	if _, err := files.WriteJSON(ctx, path, d); err != nil {
		t.Fatal(err)
	}
	opt.VerifyOnly, opt.Origin = true, r.Run
	for _, missing := range []bool{false, true} {
		if missing {
			if err := files.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
		shown, err := Show(ctx, opt.StateDir, r.Run)
		if err != nil || shown.Status != "incomplete" || shown.Failure != failure.CodeUnconfirmed {
			t.Fatalf("missing=%t: inconsistent device accepted: %+v %v", missing, shown, err)
		}
		v, err := Run(ctx, p, opt)
		if err != nil || v.Devices[id].Recovery != nil || ds[id].writes != 1 || ds[id].saves != 1 {
			t.Fatalf("missing=%t: unsafe recovery after ambiguous receipt: %+v %v", missing, v, err)
		}
	}
}
