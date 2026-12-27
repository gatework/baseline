package cli

import (
	"context"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/baseline"
)

// loadCatalog builds the catalog without a source, for listing checks.
func loadCatalog(ctx context.Context, a *app) (*assess.Catalog[*baseline.Posture], error) {
	c, err := a.inspectionSettings(ctx)
	if err != nil {
		return nil, err
	}
	return c.CheckCatalog(ctx)
}

func noSelector() device.Selector { return device.Selector{} }
