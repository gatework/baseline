package workflow_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
)

type interruptedSource struct{ onRead func(context.Context) }

func (s interruptedSource) Scan(ctx context.Context) (workflow.Scan, error) {
	scan, err := fakeSource{"first": "", "second": "", "third": ""}.Scan(ctx)
	for i := range scan.Targets {
		read := scan.Targets[i].Read
		scan.Targets[i].Read = func(ctx context.Context) (string, report.Source, error) {
			s.onRead(ctx)
			return read(ctx)
		}
	}
	return scan, err
}

func lifecycleRunner(t *testing.T, src workflow.Source, vendors workflow.Vendors, options workflow.Options) *workflow.Runner {
	t.Helper()
	cat, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Decode([]byte("layers: []"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := workflow.New(src, vendors, pol, cat, options)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFinalEventsIncludeFailedAndQueuedRows(t *testing.T) {
	for _, tc := range []struct {
		code    failure.Code
		wantErr error
		read    func(context.Context, context.CancelFunc)
	}{
		{failure.CodeInternal, nil, func(context.Context, context.CancelFunc) { panic("private-marker") }},
		{failure.CodeTimeout, context.DeadlineExceeded, func(ctx context.Context, _ context.CancelFunc) { <-ctx.Done() }},
		{failure.CodeCancelled, context.Canceled, func(_ context.Context, cancel context.CancelFunc) { cancel() }},
	} {
		t.Run(string(tc.code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				onRead := func(ctx context.Context) { tc.read(ctx, cancel) }
				code, wantErr := tc.code, tc.wantErr
				r := lifecycleRunner(t, interruptedSource{onRead}, fakeVendors{}, workflow.Options{Workers: 1})
				finished := make(map[string]int)
				rep, err := r.CheckWithEvents(ctx, device.Selector{}, batch.Events[report.Device]{Finished: func(res batch.Result[report.Device]) {
					finished[res.Device.ID]++
					if res.State == batch.StateSucceeded || res.Value.Device.ID != res.Device.ID || res.Value.Error != string(code) || failure.Primary(res.Err) != code || strings.Contains(res.Err.Error(), "private-marker") {
						t.Errorf("wrong final event: %+v", res)
					}
				}})
				if !errors.Is(err, wantErr) || len(rep.Devices) != 3 {
					t.Fatalf("report rows %d, error %v", len(rep.Devices), err)
				}
				for _, row := range rep.Devices {
					if finished[row.Device.ID] != 1 || row.Error != string(code) {
						t.Fatalf("completion for %q: %d events, %s", row.Device.ID, finished[row.Device.ID], row.Error)
					}
				}
			})
		})
	}
}

func TestReviewVisitorPanicIsNotReplayed(t *testing.T) {
	r := lifecycleRunner(t, fakeSource{"sw": ""}, fakeVendors{}, workflow.Options{})
	selection, err := r.Select(t.Context(), device.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	err = r.ReviewEach(t.Context(), selection, nil, func(report.Device, *baseline.Posture, []report.Check) error {
		calls++
		panic("private-marker")
	})
	if calls != 1 || failure.Primary(err) != failure.CodeInternal || strings.Contains(err.Error(), "private-marker") {
		t.Fatalf("visitor calls %d, error %v", calls, err)
	}
}

func TestPendingTopologyCancellationFinishesOnce(t *testing.T) {
	src := &topologySource{rows: []*topologyDevice{
		{name: "LAB-SW01", role: baseline.WiredSwitch, ports: []baseline.Interface{{Kind: baseline.InterfacePhysical, Name: "Eth1/1", Description: "LAB-SW02 Eth1/2", DescriptionLine: 1}}},
		{name: "LAB-SW02", role: baseline.WiredSwitch},
	}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := lifecycleRunner(t, src, src, workflow.Options{Workers: 1, ObservedRules: func(*baseline.Posture, evidence.Coverage, []assess.RuleOutcome) map[assess.RuleID][]string {
		cancel()
		return nil
	}})
	sel, err := device.ParseSelector("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	rep, err := r.CheckWithEvents(ctx, sel, batch.Events[report.Device]{Finished: func(res batch.Result[report.Device]) {
		count++
		if res.Value.Error != workflow.CodeCancelled || res.State != batch.StateFailed {
			t.Errorf("wrong deferred result: %+v", res)
		}
	}})
	if !errors.Is(err, context.Canceled) || len(rep.Devices) != 1 || count != 1 || src.rows[1].reads.Load() != 1 {
		t.Fatalf("deferred cancellation: %v, %d events", err, count)
	}
}

type rejectedEvidence struct{ cause error }

func (s rejectedEvidence) Scan(ctx context.Context) (workflow.Scan, error) {
	scan, err := fakeSource{"first": ""}.Scan(ctx)
	scan.Targets[0].Read = func(context.Context) (string, report.Source, error) {
		return "", report.Source{}, errors.Join(errors.New("private"), s.cause)
	}
	return scan, err
}

func TestParseFailure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		cause error
		want  failure.Code
	}{
		{context.Canceled, failure.CodeCancelled},
		{context.DeadlineExceeded, failure.CodeTimeout},
		{&parse.LimitError{Resource: "lines", Limit: 1, Observed: 2}, failure.CodeLimit},
	} {
		r := lifecycleRunner(t, rejectedEvidence{tc.cause}, fakeVendors{}, workflow.Options{})
		rows, err := r.Extract(t.Context(), device.Selector{})
		if err != nil || len(rows) != 1 || rows[0].Error != string(tc.want) {
			t.Errorf("%v: got %+v, %v, want %s", tc.cause, rows, err, tc.want)
		}
	}
}

func TestAssessmentTimeFollowsCollection(t *testing.T) {
	t.Parallel()
	now := time.Unix(990, 0)
	src := newOfflineFleet(2)
	read := src[0].Read
	src[0].Read = func(ctx context.Context) (string, report.Source, error) {
		now = time.Unix(1000, 0)
		return read(ctx)
	}
	src[1].Read = func(ctx context.Context) (string, report.Source, error) {
		text, s, err := read(ctx)
		s.CapturedAt = now.Add(time.Second)
		return text, s, err
	}
	r := lifecycleRunner(t, src, fakeVendors{}, workflow.Options{Workers: 1, Now: func() time.Time { return now }})
	rows, err := workflow.Project(t.Context(), r, device.Selector{}, func(x workflow.Extracted) report.Source { return x.Source })
	if err != nil || len(rows) != 2 || rows[0].Reason != "" || rows[1].Reason != "future_evidence" {
		t.Fatalf("projected sources: %+v %v", rows, err)
	}
}
