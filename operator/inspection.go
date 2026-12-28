package operator

import (
	"context"
	"strings"
	"time"

	"github.com/gatework/baseline"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
)

type configurationInspection struct {
	posture *baseline.Posture
	dialect string
	id      string
	at      time.Time
}

// inspectConfiguration checks the receipt and only those facets needed for
// this observation. An unrelated parser gap must not invalidate a known fact.
func inspectConfiguration(ctx context.Context, req replay.Request, facets ...evidence.Dimension) (configurationInspection, string, error) {
	var empty configurationInspection
	if err := ctx.Err(); err != nil {
		return empty, "", err
	}
	if req.Ref.Module != "baseline" || strings.TrimSpace(req.Ref.Environment) == "" || strings.TrimSpace(req.Ref.ID) == "" ||
		!evidence.Digest(req.DeviceKey).Valid() {
		return empty, "", op.ErrArguments
	}
	output, id, gap := configurationOutput(req)
	if gap != "" {
		return empty, gap, nil
	}
	ex, dialect, gap := extractConfiguration(ctx, req.Member.Device, output.Raw)
	if err := ctx.Err(); err != nil {
		return empty, "", err
	}
	if gap != "" {
		return empty, gap, nil
	}
	for _, facet := range facets {
		if status := ex.Coverage.Status(facet); !status.Complete() {
			return empty, "facet_" + status.String(), nil
		}
	}
	return configurationInspection{posture: ex.Posture, dialect: dialect, id: id, at: output.RecordedAt}, "", nil
}
