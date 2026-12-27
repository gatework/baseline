package deploy

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/rollout"
	"github.com/gatework/netops/v2/store"

	"github.com/gatework/baseline/remediate"
)

type model struct {
	Digest    evidence.Digest
	Satisfied bool
}
type stageKey struct{ action, stage int }
type operation struct {
	Manifest string
	Device   string
	Count    int
	SaveOnly bool
}

func (o operation) Kind() change.Kind      { return "baseline.remediate" }
func (o operation) Validate() error        { return nil }
func (o operation) Eligible(model) error   { return nil }
func (o operation) Satisfied(m model) bool { return m.Satisfied }
func (o operation) Render(model) (change.Script, error) {
	if o.SaveOnly {
		return change.Script{Commands: change.Commands("save_only")}, nil
	}
	commands := make([]change.Command, o.Count)
	for i := range commands {
		commands[i].Text = strconv.Itoa(i)
	}
	return change.Script{Commands: commands}, nil
}

type batchDialer struct {
	open    OpenSession
	devices map[string]*stageSession
}

func (b *batchDialer) CheckCredentials(_ context.Context, d device.Device) error {
	return b.open.Authorize(d)
}
func (b *batchDialer) Open(ctx context.Context, d device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	// Bound total lease use below the one-hour netops lease TTL.
	ctx, cancel := context.WithTimeout(ctx, 50*time.Minute)
	defer cancel()
	return b.open.Open(ctx, d, func(ctx context.Context, session Session) error {
		s := b.devices[d.ID]
		s.native = session
		err := fn(ctx, s)
		// Finalize may repair a failed journal write, but it cannot perform a
		// skipped save. Never let that repair alone open the next wave.
		if err == nil && !s.receipt.Persisted {
			err = failure.New(failure.CodeUnconfirmed, "deploy: missing persistence proof")
		}
		return errors.Join(err, s.record(ctx))
	})
}

func reviewedStages(d remediate.DevicePlan, includeManual bool) []stageKey {
	var steps []stageKey
	for i, a := range d.Actions {
		if a.Status != remediate.Ready && !(includeManual && a.Status == remediate.Manual) {
			continue
		}
		for k := range a.Stages {
			steps = append(steps, stageKey{i, k})
		}
	}
	return steps
}

func (b *batchDialer) addPlans(ctx context.Context, p remediate.Plan, opt Options, r Report, files *store.Store, req *ops.DeployRequest[model]) error {
	for _, d := range p.Devices {
		steps := reviewedStages(d, opt.VerifyOnly)
		if len(steps) == 0 {
			continue
		}
		s := &stageSession{opt: opt, d: d, steps: steps, plan: p.Digest, files: files, run: r.Run, receipt: r.Devices[d.Device.ID]}
		b.devices[d.Device.ID] = s
		target, err := s.executionPlan(ctx)
		if err != nil {
			return err
		}
		if req.Save {
			if req.SaveProcedures == nil {
				req.SaveProcedures = make(map[string]evidence.Digest)
			}
			req.SaveProcedures[d.Device.ID] = d.SaveProcedure
		}
		req.Plans = append(req.Plans, target)
	}
	return nil
}

// Select immutable journal commands before admission. The pending marker is
// only a hint here. Precheck must rebind it under the wave's device lease.
func (s *stageSession) executionPlan(ctx context.Context) (*change.Plan[model], error) {
	base := s.baseline()
	op := operation{Manifest: s.plan, Device: s.d.Device.ID, Count: len(s.steps)}
	if !s.opt.VerifyOnly {
		m, err := s.readPending(ctx)
		if err != nil {
			return nil, err
		}
		if m.Plan == s.plan && m.Observed.Valid() && (m.Committed == nil || !*m.Committed) {
			s.retry = m
			base, op.SaveOnly = m.Observed, true
		}
	}
	codec, err := change.NewCodec(func(m model) evidence.Digest { return m.Digest }, change.DecodeAs[model, operation](op.Kind()))
	if err != nil {
		return nil, err
	}
	return codec.NewPlan(change.Meta{ID: s.plan, Author: s.opt.Actor, Ticket: s.opt.Ticket, Created: time.Now().UTC()}, s.d.Device, model{Digest: base}, op)
}

func (b *batchDialer) waves(p remediate.Plan, opt Options, plans []*change.Plan[model]) ([]rollout.Wave, error) {
	if opt.VerifyOnly {
		targets := make([]device.Device, 0, len(plans))
		for _, t := range plans {
			targets = append(targets, t.Target())
		}
		return rollout.Schedule(targets, rollout.Strategy{WaveSize: 4})
	}
	var out []rollout.Wave
	for i, ids := range p.Waves {
		w := rollout.Wave{Index: i + 1}
		for _, id := range ids {
			s := b.devices[id]
			if s == nil {
				return nil, fmt.Errorf("deploy: unplanned wave member %q", id)
			}
			w.Devices = append(w.Devices, s.d.Device)
		}
		out = append(out, w)
	}
	if len(out) == 0 {
		return nil, errors.New("deploy: missing reviewed waves")
	}
	return out, nil
}
