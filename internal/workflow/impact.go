package workflow

import (
	"context"
	"slices"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/collection"

	"github.com/gatework/baseline/report"
)

// PolicyPair evaluates a replacement policy on the formal runner's evidence.
// IDs are selected from the union so removed and newly declared checks survive.
type PolicyPair struct {
	Formal, Trial *Runner
	IDs           []assess.RuleID
	At            time.Time
}

// PolicyResult contains one half of the comparison for a single device.
type PolicyResult struct {
	Device report.Device
	Checks []report.Check
}

func (r *Runner) pairedScope(keep map[assess.RuleID]bool) ruleScope {
	s := ruleScope{known: r.catalog.IDs(), excluded: map[assess.RuleID]bool{}}
	for _, id := range s.known {
		if keep[id] {
			s.selected = append(s.selected, id)
		} else {
			s.excluded[id] = true
		}
	}
	return s
}

// ComparePolicies reads and extracts each configuration once. The two
// evaluations share topology, evidence and time but never a policy engine.
// The projection must be pure and safe to run in different workers.
func ComparePolicies[T any](
	ctx context.Context,
	selection Selection,
	pair PolicyPair,
	project func(PolicyResult, PolicyResult) T,
) ([]T, error) {
	devices := selection.Devices()
	if len(devices) == 0 {
		return nil, ErrNoTargets
	}
	if err := collection.ValidateTargets(ctx, devices); err != nil {
		return nil, err
	}
	if len(pair.IDs) == 0 {
		return nil, ErrNoChecks
	}
	keep := make(map[assess.RuleID]bool, len(pair.IDs))
	for _, id := range pair.IDs {
		keep[id] = true
	}
	before, after := pair.Formal.pairedScope(keep), pair.Trial.pairedScope(keep)
	formal, err := pair.Formal.prepare(ctx, selection.targets, before, pair.At)
	if err != nil {
		return nil, err
	}
	trial, err := pair.Trial.prepare(ctx, selection.targets, after, pair.At)
	if err != nil {
		return nil, err
	}

	// The two policies may add or remove text dialects. The extraction must
	// report unsupported dialects consistently for the union of both catalogs.
	reader := *pair.Formal
	reader.o.Now = func() time.Time { return pair.At }
	reader.dialects = slices.Clone(reader.dialects)
	for _, dim := range pair.Trial.dialects {
		if !slices.Contains(reader.dialects, dim) {
			reader.dialects = append(reader.dialects, dim)
		}
	}
	work := selectionBatch{selection: selection, devices: devices, topology: NeedsPeers(pair.IDs)}
	rows := make([]T, len(devices))
	evaluate := func(ctx context.Context, i int, x Extracted) report.Device {
		a := pair.Formal.evaluate(ctx, x, formal.policies[i], formal.checks, before)
		b := pair.Trial.evaluate(ctx, x, trial.policies[i], trial.checks, after)
		rows[i] = project(
			PolicyResult{Device: a, Checks: formal.checks},
			PolicyResult{Device: b, Checks: trial.checks},
		)
		return report.Device{Device: x.Device}
	}
	if _, err := reader.walkSelection(ctx, work, evaluate); err != nil {
		return nil, err
	}
	return rows, ctx.Err()
}
