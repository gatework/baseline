package workflow

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

// Reviewed selects the saved identities from a previously scoped inventory scan.
// An identity from the report that disappeared from the inventory requires a new scan.
func (s Selection) Reviewed(saved []report.Device, sel device.Selector) (Selection, error) {
	wanted := make(map[string]bool)
	for _, row := range saved {
		if sel.Match(row.Device) {
			wanted[row.Device.ID] = true
		}
	}
	selected := make([]Target, 0, len(wanted))
	for _, t := range s.targets {
		if wanted[t.Device.ID] {
			selected = append(selected, t)
			delete(wanted, t.Device.ID)
		}
	}
	if len(wanted) != 0 {
		return Selection{}, fmt.Errorf("workflow: %d reviewed devices no longer match inventory", len(wanted))
	}
	if len(selected) == 0 {
		return Selection{}, ErrNoTargets
	}
	return Selection{scan: s.scan, targets: selected}, nil
}

type assessmentOutput func(report.Device, *baseline.Posture, []report.Check) report.Device

// ReviewEach evaluates devices with the bounded check worker pool. The visitor
// may run concurrently and receives the model from the same configuration read.
// A visitor error cancels remaining work and is returned after workers stop.
func (r *Runner) ReviewEach(ctx context.Context, selection Selection, ids []assess.RuleID, visit func(report.Device, *baseline.Posture, []report.Check) error) error {
	scope, err := r.ruleScope(ids)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	_, err = r.checkSelection(ctx, selection, scope, batch.Events[report.Device]{}, func(d report.Device, p *baseline.Posture, checks []report.Check) report.Device {
		defer func() {
			if recover() != nil {
				cancel(failure.New(failure.CodeInternal, "review visitor"))
			}
		}()
		if ctx.Err() == nil {
			if visitErr := visit(d, p, checks); visitErr != nil {
				cancel(visitErr)
			}
		}
		// The visitor consumed the row. Retain only its identity in batch results.
		return report.Device{Device: d.Device}
	})
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	return err
}

// ReviewInputs retains the typed models from the same backup reads used for assessment.
func (r *Runner) ReviewInputs(ctx context.Context, selection Selection, ids []assess.RuleID) (report.Report, map[string]*baseline.Posture, error) {
	scope, err := r.ruleScope(ids)
	if err != nil {
		return report.Report{}, nil, err
	}
	models := make(map[string]*baseline.Posture, len(selection.targets))
	var mu sync.Mutex
	rep, err := r.checkSelection(ctx, selection, scope, batch.Events[report.Device]{}, func(d report.Device, p *baseline.Posture, _ []report.Check) report.Device {
		if p != nil {
			mu.Lock()
			models[d.Device.ID] = p
			mu.Unlock()
		}
		return d
	})
	return rep, models, err
}

// LiveReport checks an in-memory device read with the same inventory and policy
// used for planning. Peers are available for corroborating cabling descriptions.
func (r *Runner) LiveReport(ctx context.Context, selection Selection, d device.Device, ids []assess.RuleID, config string) (report.Report, *baseline.Posture, error) {
	s, err := selection.ForDevice(d)
	if err != nil {
		return report.Report{}, nil, err
	}
	t := s.targets[0]
	t.Source = report.Source{Status: backup.StatusAvailable}
	t.Read = func(context.Context) (string, report.Source, error) { return config, t.Source, nil }
	s.targets = []Target{t}
	s.scan.Targets = slices.Clone(s.scan.Targets)
	for i := range s.scan.Targets {
		if s.scan.Targets[i].Device.ID == d.ID {
			s.scan.Targets[i] = t
		}
	}
	rep, models, err := r.ReviewInputs(ctx, s, ids)
	return rep, models[d.ID], err
}
