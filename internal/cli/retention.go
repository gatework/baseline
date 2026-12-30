package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

type artifactExportKey struct{}

// ExportPublication belongs to one synchronous export. The caller finalizes
// it at the external publication boundary, never when a scratch file closes.
type ExportPublication struct {
	ReportID evidence.Digest
	Blocked  bool

	path, name     string
	pending, final []environment.Hold
}

// WithArtifactExport marks a linked operation that publishes its output file.
// An inline response is not itself a durable artifact.
func WithArtifactExport(ctx context.Context, state *ExportPublication) context.Context {
	return context.WithValue(ctx, artifactExportKey{}, state)
}

func exporting(ctx context.Context) *ExportPublication {
	export, _ := ctx.Value(artifactExportKey{}).(*ExportPublication)
	return export
}

// Finish transfers protection to the durable owner if the artifact is visible
// or visibility is uncertain. On definite failure it releases this attempt only.
// A failed transfer leaves the unique pending holds for manual reconciliation.
func (p *ExportPublication) Finish(ctx context.Context, visible bool) error {
	if p == nil || len(p.pending) == 0 {
		return nil
	}
	var acquire []environment.Hold
	if visible {
		acquire = p.final
	}
	pending := p.pending
	p.pending, p.final = nil, nil
	// The request may have been canceled during staging or immediately after
	// the rename. Complete this short local transaction in either case.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	db, err := environment.OpenWriter(ctx, p.path, p.name)
	if err != nil {
		return err
	}
	return errors.Join(db.ExchangeHolds(ctx, acquire, pending), db.Close())
}

// A plan or committed report --collect has a durable owner independently of
// any optional export. Its protection must survive a failed external write.
func (a *app) protect(ctx context.Context, name, kind, owner string, ids []string) error {
	return a.stageExport(ctx, name, kind, owner, ids, nil)
}

func (a *app) stageExport(ctx context.Context, name, kind, owner string, ids []string, p *ExportPublication) error {
	if len(ids) == 0 {
		return nil
	}
	path, err := environment.Path(a.runtimeEnv().DatabaseTarget(name), name)
	if err != nil {
		return err
	}
	db, err := environment.OpenWriter(ctx, path, name)
	if err != nil {
		return err
	}
	holds := make([]environment.Hold, 0, len(ids))
	for _, id := range ids {
		holds = append(holds, environment.Hold{CollectionID: id, Kind: kind, Owner: owner})
	}
	if p == nil {
		return errors.Join(db.SetHolds(ctx, holds, true), db.Close())
	}
	p.path, p.name, p.final = path, name, holds
	p.pending = slices.Clone(holds)
	attempt := owner + "." + rand.Text()
	for i := range p.pending {
		p.pending[i].Kind = kind + "-pending"
		p.pending[i].Owner = attempt
	}
	if err := errors.Join(db.SetHolds(ctx, p.pending, true), db.Close()); err != nil {
		return errors.Join(err, p.Finish(ctx, false))
	}
	return nil
}

func (a *app) protectReport(ctx context.Context, r *report.Report, p *ExportPublication) error {
	if r.PolicyBasis != policyFormal || r.PolicyDigest != "" {
		return nil
	}
	var ids []string
	for _, d := range r.Devices {
		if d.Source.BatchID != "" {
			ids = append(ids, d.Source.BatchID)
		}
		ids = append(ids, d.PeerCollections...)
	}
	if len(ids) == 0 {
		return nil
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	h := evidence.NewHasher("baseline/report/v1").String("environment", r.Environment).String("created", r.GeneratedAt.UTC().Format(time.RFC3339Nano))
	for _, id := range ids {
		h.String("batch", id)
	}
	for _, d := range r.Devices {
		h.String("device", d.Device.ID)
	}
	for _, c := range r.Checks {
		h.String("rule", string(c.ID)).String("definition", string(c.Definition))
	}
	owner := h.Sum()
	if err := a.stageExport(ctx, r.Environment, "baseline-report", string(owner), ids, p); err != nil {
		return err
	}
	r.ReportID = owner
	return nil
}
