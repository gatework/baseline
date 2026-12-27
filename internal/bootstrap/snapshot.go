package bootstrap

import (
	"context"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/baseline/internal/source"
)

// SnapshotObservations verifies exactly the configurations that baseline would audit.
func SnapshotObservations(ctx context.Context, set *snapshot.Set, selected []device.Device) (backup.Observations, error) {
	src := source.NewPinnedSet(set, ncboot.CleanConfig)
	scan, err := src.Scan(ctx)
	if err != nil {
		return backup.Observations{}, err
	}
	return scan.Observations(ctx, selected, nil)
}
