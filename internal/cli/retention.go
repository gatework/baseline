package cli

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

type artifactExportKey struct{}

// ExportPublication contains only durable IDs and the publication state.
// The linked caller reads it after the synchronous CLI invocation returns.
type ExportPublication struct {
	ReportID evidence.Digest
	Blocked  bool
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

// protect registers references prior to publication. Keep them if an external
// write returns an ambiguous durability error. Readers never establish holds.
func (a *app) protect(ctx context.Context, name, kind, owner string, ids []string) error {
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
	return errors.Join(db.SetHolds(ctx, holds, true), db.Close())
}

func (a *app) protectReport(ctx context.Context, r *report.Report) error {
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
	if err := a.protect(ctx, r.Environment, "baseline-report", string(owner), ids); err != nil {
		return err
	}
	r.ReportID = owner
	return nil
}
