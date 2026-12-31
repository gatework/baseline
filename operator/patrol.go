package operator

import (
	"cmp"
	"context"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
)

// ReadPatrol exposes the same read-only assessment as the native CLI.
func ReadPatrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	return cli.ReadPatrol(ctx, q)
}

func withPatrol(s scope, items []operator.Operation) []operator.Operation {
	if s.bound {
		return patrol.BindWithReview(items, "baseline", ReadPatrol, cmp.Or(s.environment, "default"))
	}
	return patrol.BindWithReview(items, "baseline", ReadPatrol)
}
