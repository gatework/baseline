package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/device"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/policy"
)

// ValidateDevices resolves the full policy before collection creates a batch or opens a session.
func (r *Runner) ValidateDevices(ctx context.Context, targets []device.Device) error {
	known, now := r.catalog.IDs(), r.o.Now()
	for _, d := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		resolved, err := r.policy.Resolve(d, now, known)
		if err == nil {
			_, err = r.engine(resolved.Policy)
		}
		if err != nil {
			return fmt.Errorf("%w: device %s: %w", policy.ErrInvalid, d.ID, err)
		}
	}
	return nil
}

func (r *Runner) engine(p assess.Policy) (*assess.Engine[*baseline.Posture], error) {
	key, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("workflow: policy key: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if v := r.profiles[string(key)]; v != nil {
		return v, nil
	}
	engine, err := assess.NewEngine(r.catalog, p, assess.Options{Logger: r.o.Logger})
	if err != nil {
		return nil, err
	}
	if r.o.ValidateParams != nil {
		for _, id := range slices.Sorted(maps.Keys(p.Rules)) {
			if err := r.o.ValidateParams(string(id), p.Rules[id].Params); err != nil {
				return nil, err
			}
		}
	}
	r.profiles[string(key)] = engine
	return engine, nil
}
