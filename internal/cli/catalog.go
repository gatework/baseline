package cli

import (
	"context"

	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/report"
)

// declarations loads policy-defined text checks even when no source was selected.
func (a *app) declarations(ctx context.Context) ([]report.Check, error) {
	c, err := a.load(ctx)
	if err != nil {
		return nil, err
	}
	pol, err := bootstrap.LoadPolicy(c.Policy)
	if err != nil {
		return nil, err
	}
	catalog, err := bootstrap.Catalog(pol)
	if err != nil {
		return nil, err
	}
	checks := make([]report.Check, 0, len(catalog.IDs()))
	for _, m := range catalog.Metas() {
		checks = append(checks, report.Declaration(m, check.SensitiveParam))
	}
	return checks, nil
}
