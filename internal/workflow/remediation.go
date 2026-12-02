package workflow

import (
	"context"
	"fmt"
	"slices"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/backup"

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
	return Selection{s.all, selected}, nil
}

// ReviewInputs retains the typed models from the same backup reads used for assessment.
func (r *Runner) ReviewInputs(ctx context.Context, selection Selection, ids []assess.RuleID) (report.Report, map[string]*baseline.Posture, error) {
	scope, err := r.ruleScope(ids)
	if err != nil {
		return report.Report{}, nil, err
	}
	models := make(map[string]*baseline.Posture, len(selection.targets))
	rep, err := r.checkSelection(ctx, selection, scope, batch.Events[report.Device]{}, models)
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
	s.all = slices.Clone(s.all)
	for i := range s.all {
		if s.all[i].Device.ID == d.ID {
			s.all[i] = t
		}
	}
	rep, models, err := r.ReviewInputs(ctx, s, ids)
	return rep, models[d.ID], err
}
