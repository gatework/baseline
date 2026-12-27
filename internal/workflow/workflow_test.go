package workflow_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
)

type fakeSource map[string]string

func (f fakeSource) Scan(context.Context) (workflow.Scan, error) {
	out := make([]workflow.Target, 0, len(f))
	for name, text := range f {
		d := device.Device{ID: name, Name: name, Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(len(out) + 1)})}
		src := report.Source{Status: backup.StatusAvailable}
		out = append(out, workflow.Target{Device: d, Source: src, Read: func(context.Context) (string, report.Source, error) {
			if text == "unreadable" {
				src.Status = backup.StatusInvalid
				return "", src, errors.New("unreadable")
			}
			return text, src, nil
		}})
	}
	return workflow.Scan{Targets: out}, nil
}

type readError struct{}

func (readError) Error() string        { return "internal failure details" }
func (readError) SourceReason() string { return "missing" }

type failedSource struct{ fakeSource }

func (f failedSource) Scan(ctx context.Context) (workflow.Scan, error) {
	ts, err := f.fakeSource.Scan(ctx)
	for i := range ts.Targets {
		ts.Targets[i].Read = func(context.Context) (string, report.Source, error) {
			return "", report.Source{Status: backup.StatusMissing}, fmt.Errorf("read snapshot: %w", readError{})
		}
	}
	return ts, err
}

// fakeExtractor yields a posture with telnet on when the text says so.
type fakeExtractor struct{}

func (fakeExtractor) Facets() []evidence.Dimension {
	return []evidence.Dimension{baseline.FacetService, baseline.FacetTelnet}
}
func (fakeExtractor) Vendor() string          { return "fake" }
func (fakeExtractor) Dialect() config.Dialect { return profiles.Comware() }
func (fakeExtractor) Extract(_ context.Context, d device.Device, doc *config.Document) (baseline.Extraction, error) {
	if d.ID == "empty-model" {
		return baseline.Extraction{}, nil
	}
	p := &baseline.Posture{Device: d, Config: doc}
	p.Services.Telnet.State = baseline.StateDisabled
	if len(doc.Normalized()) > 0 && doc.Normalized()[0] == "telnet server enable" {
		p.Services.Telnet.State = baseline.StateEnabled
	}
	return baseline.NewTally(d.ID, "fake", fakeExtractor{}.Facets()...).Result(p), nil
}

type fakeVendors struct{}

func (fakeVendors) For(_ device.Device, text string) (baseline.Extractor, bool) {
	return fakeExtractor{}, text != "unknown"
}

func TestRunner_Check(t *testing.T) {
	t.Parallel()
	cat, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Decode([]byte(`
layers: [{name: default}]
waivers: [{id: W, scope: [waived], checks: [service.telnet], reason: r, owner: o, expires: 2099-01-01}]
`))
	if err != nil {
		t.Fatal(err)
	}
	src := fakeSource{"open": "telnet server enable", "waived": "telnet server enable", "clean": "", "unknown": "unknown",
		"broken": "unreadable", "empty-model": ""}
	r, err := workflow.New(src, fakeVendors{}, pol, cat, workflow.Options{Now: func() time.Time { return time.Unix(0, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Check(t.Context(), device.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]report.Status{"open": report.StatusFail, "waived": report.StatusWaived, "clean": report.StatusPass,
		"unknown": report.StatusError, "broken": report.StatusError, "empty-model": report.StatusError}
	wantError := map[string]string{"unknown": workflow.CodeUnsupported, "broken": workflow.CodeRead, "empty-model": workflow.CodeExtract}
	if len(rep.Devices) != len(want) {
		t.Fatalf("got %d device reports, want %d", len(rep.Devices), len(want))
	}
	for _, d := range rep.Devices {
		if code := wantError[d.Device.ID]; d.Error != code {
			t.Errorf("%s: error %q, want %q", d.Device.ID, d.Error, code)
		}
		if got := d.Status(assess.RuleID("service.telnet")); got != want[d.Device.ID] {
			t.Errorf("%s: %s, want %s", d.Device.ID, got, want[d.Device.ID])
		}
		if d.Device.ID == "clean" && d.Status("line.vty_aaa") != report.StatusUnsupported {
			t.Errorf("unsupported facet: %s", d.Status("line.vty_aaa"))
		}
	}
	if rep.Highest() != assess.SeverityHigh || len(rep.Failed()) != len(wantError) {
		t.Errorf("highest %s failed %d", rep.Highest(), len(rep.Failed()))
	}
}

func TestNew_rejectsUnknownChecks(t *testing.T) {
	t.Parallel()
	cat, _ := check.New()
	pol, _ := policy.Decode([]byte("layers: [{name: a, checks: {bogus.check: {}}}]"))
	if _, err := workflow.New(fakeSource{}, fakeVendors{}, pol, cat, workflow.Options{}); !errors.Is(err, policy.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunnerSourceReason(t *testing.T) {
	t.Parallel()
	cat, _ := check.New()
	pol, _ := policy.Decode([]byte("layers: []"))
	r, err := workflow.New(failedSource{fakeSource{"sw": ""}}, fakeVendors{}, pol, cat, workflow.Options{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Check(t.Context(), device.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Devices) != 1 || rep.Devices[0].Error != workflow.CodeRead || rep.Devices[0].Reason != "missing" {
		t.Errorf("expected wrapped source error to expose its reason, got %+v", rep.Devices)
	}
}
