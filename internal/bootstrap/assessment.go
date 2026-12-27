package bootstrap

import (
	"context"
	"time"

	"github.com/gatework/baseline/internal/workflow"
)

// BuildAssessment uses an already verified immutable member. The normal rule,
// vendor and naming configuration still applies, without any live provider.
func BuildAssessment(ctx context.Context, c Config, target workflow.Target) (*App, error) {
	naming, err := c.namingRules()
	if err != nil {
		return nil, err
	}
	return buildSource(ctx, c, c.Logger, naming, time.Now, assessmentSource{target})
}

type assessmentSource struct{ target workflow.Target }

func (s assessmentSource) Scan(ctx context.Context) (workflow.Scan, error) {
	return workflow.Scan{Targets: []workflow.Target{s.target}}, ctx.Err()
}
